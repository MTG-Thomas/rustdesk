package lifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
)

func TestStagedSignedImageStaysPinnedUntilTeardown(t *testing.T) {
	baseline := os.Getenv("BIFROST_QS_TEST_SIGNED_ARTIFACT")
	if baseline == "" {
		t.Skip("requires the signed verification fixture supplied by Windows CI")
	}
	info, err := os.Stat(baseline)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, baseline)
	}))
	defer server.Close()
	policy := artifact.Policy{
		URL: server.URL + "/support.exe", Origin: server.URL, Bytes: info.Size(),
		SHA256:              "8555777215510d83d2d61c9dc984e4fcc838bd7e79f9d18a42585431f5e8bb47",
		PublisherThumbprint: "4230334F8A7DD84E50D0273EF379E8B4A82F5DA5",
	}
	staged := filepath.Join(t.TempDir(), "support.exe")
	pin, err := stageReceiverBinary(t.Context(), server.Client(), policy, staged)
	if err != nil {
		t.Fatal("could not authenticate and pin the signed fixture", err)
	}
	defer pin.Close()
	writer, err := os.OpenFile(staged, os.O_WRONLY, 0600)
	if err == nil {
		writer.Close()
		t.Fatal("verified image could be reopened for writes")
	}
	if err := os.Rename(staged, staged+".replaced"); err == nil {
		t.Fatal("verified image could be replaced")
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal("closing the pin did not permit cleanup", err)
	}
}

func TestPinRechecksDigestAfterTakingHandle(t *testing.T) {
	staged := filepath.Join(t.TempDir(), "support.exe")
	approved := []byte("approved")
	digest := sha256.Sum256(approved)
	policy := artifact.Policy{Bytes: int64(len(approved)), SHA256: hex.EncodeToString(digest[:])}
	if err := os.WriteFile(staged, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	pin, err := pinReceiverBinary(staged, policy)
	if pin != nil {
		pin.Close()
	}
	if err != ErrStopped || pin != nil {
		t.Fatal("modified executable accepted")
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal("failed verification leaked the file handle", err)
	}
}
