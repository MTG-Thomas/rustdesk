package lifecycle

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/sessiondir"
	"golang.org/x/sys/windows"
)

type stagedReceiver struct {
	directory               *sessiondir.Directory
	path, executable, nonce string
}

func withStagedReceiver(ctx context.Context, release string, trust artifact.ReleaseTrust, run func(stagedReceiver) error) (result error) {
	policy, err := artifact.VerifyRelease(release, trust)
	if err != nil || ctx.Err() != nil {
		return ErrStopped
	}
	directory, err := sessiondir.New()
	if err != nil {
		return ErrStopped
	}
	defer func() {
		if directory.Cleanup() != nil {
			result = errors.Join(result, ErrStopped)
		}
	}()
	path, err := directory.Path()
	if err != nil {
		return ErrStopped
	}
	executable, err := directory.FilePath("support.exe")
	if err != nil {
		return ErrStopped
	}
	client := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second}}
	pin, err := stageReceiverBinary(ctx, client, policy, executable)
	client.CloseIdleConnections()
	if err != nil {
		return ErrStopped
	}
	defer func() {
		if pin.Close() != nil {
			result = errors.Join(result, ErrStopped)
		}
	}()
	if ctx.Err() != nil {
		return ErrStopped
	}
	return run(stagedReceiver{directory, path, executable, strings.TrimPrefix(filepath.Base(path), "mtg-quick-support-")})
}

func stageReceiverBinary(ctx context.Context, client *http.Client, policy artifact.Policy, executable string) (*os.File, error) {
	var pin *os.File
	err := artifact.Fetch(ctx, client, policy, executable, func(ctx context.Context, path, publisher string) error {
		file, err := pinReceiverBinary(path, policy)
		if err != nil {
			return err
		}
		if artifact.VerifyWindowsAuthenticode(ctx, path, publisher) != nil {
			file.Close()
			return ErrStopped
		}
		pin = file
		return nil
	})
	return pin, err
}

// Keep the verified image pinned across invitation redemption and child creation.
// Rehash after taking the no-write/no-delete handle, before Authenticode checks it.
func pinReceiverBinary(path string, policy artifact.Policy) (*os.File, error) {
	name, err := windows.UTF16FromString(path)
	if err != nil || policy.Bytes <= 0 || policy.Bytes > artifact.MaxBytes {
		return nil, ErrStopped
	}
	handle, err := windows.CreateFile(&name[0], windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, ErrStopped
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		windows.CloseHandle(handle)
		return nil, ErrStopped
	}
	file := os.NewFile(uintptr(handle), path)
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, policy.Bytes+1))
	if err != nil || n != policy.Bytes || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), policy.SHA256) {
		file.Close()
		return nil, ErrStopped
	}
	return file, nil
}
