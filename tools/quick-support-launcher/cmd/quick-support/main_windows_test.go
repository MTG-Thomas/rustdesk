package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
)

func TestLauncherRequiresExactInvocationAndEmbeddedPins(t *testing.T) {
	if releaseBuildPins != "" {
		t.Fatal("ordinary CI unexpectedly embeds pilot release pins")
	}
	link := "mtg-quick-support://redeem?code=0123ABCD"
	for _, args := range [][]string{nil, {link, "--install"}, {link + "&other=1"}} {
		var output bytes.Buffer
		if run(t.Context(), args, &output) != 2 || strings.Contains(output.String(), link) {
			t.Fatal("malformed invocation was accepted or exposed")
		}
	}
	for _, arg := range []string{"--check-release", link} {
		var output bytes.Buffer
		if run(t.Context(), []string{arg}, &output) != 3 || strings.Contains(output.String(), link) {
			t.Fatal("unconfigured build did not fail closed")
		}
	}
}

func TestLauncherReadsOnlyABoundedLocalDescriptor(t *testing.T) {
	path := filepath.Join(t.TempDir(), releaseDescriptorName)
	if err := os.WriteFile(path, []byte("test.descriptor.value\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if release, err := readReleaseDescriptor(path); err != nil || release != "test.descriptor.value" {
		t.Fatal("regular descriptor was not read", err)
	}
	if err := os.WriteFile(path, make([]byte, artifact.MaxReleaseBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, rejected := range []string{path, filepath.Dir(path), `\\invalid.example.test\share\quick-support-release.jwt`} {
		if release, err := readReleaseDescriptor(rejected); err == nil || release != "" {
			t.Fatal("unexpected descriptor accepted")
		}
	}
}
