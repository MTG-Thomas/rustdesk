package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/lifecycle"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/transport"
	"golang.org/x/sys/windows"
)

// The reviewed build script supplies public pins. Ordinary builds have no pins.
var releaseBuildPins string

const releaseDescriptorName = "quick-support-release.jwt"
const fixedDrive = 3

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stderr)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, output io.Writer) int {
	if len(args) != 1 || (args[0] != "--check-release" && !transport.ValidInvitationLink(args[0])) {
		fmt.Fprintln(output, "Open a Quick Support invitation from BiFrost, or run --check-release.")
		return 2
	}
	trust, err := artifact.ParseReleasePins(releaseBuildPins)
	if err != nil {
		fmt.Fprintln(output, "Quick Support release settings are unavailable in this build.")
		return 3
	}
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintln(output, "Quick Support could not locate its signed release descriptor.")
		return 3
	}
	release, err := readReleaseDescriptor(filepath.Join(filepath.Dir(executable), releaseDescriptorName))
	if err != nil {
		fmt.Fprintln(output, "Quick Support could not read its signed release descriptor.")
		return 3
	}
	if args[0] == "--check-release" {
		if _, err := artifact.VerifyRelease(release, trust); err != nil {
			fmt.Fprintln(output, "Quick Support could not verify its signed release descriptor.")
			return 3
		}
		fmt.Fprintln(output, "Quick Support release descriptor verified.")
		return 0
	}
	fmt.Fprintln(output, "Preparing Quick Support. Press Ctrl+C to cancel.")
	if err := lifecycle.RunInvitedReceiver(ctx, release, trust, args[0]); err != nil {
		fmt.Fprintln(output, "Quick Support stopped. Confirm the session outcome in BiFrost.")
		return 1
	}
	return 0
}

func readReleaseDescriptor(path string) (string, error) {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' {
		return "", artifact.ErrRejected
	}
	root, err := windows.UTF16FromString(volume + `\`)
	if err != nil || windows.GetDriveType(&root[0]) != fixedDrive {
		return "", artifact.ErrRejected
	}
	name, err := windows.UTF16FromString(path)
	if err != nil {
		return "", artifact.ErrRejected
	}
	handle, err := windows.CreateFile(&name[0], windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", artifact.ErrRejected
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	kind, err := windows.GetFileType(handle)
	if err != nil || kind != windows.FILE_TYPE_DISK {
		return "", artifact.ErrRejected
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.FileSizeHigh != 0 || info.FileSizeLow == 0 || info.FileSizeLow > artifact.MaxReleaseBytes {
		return "", artifact.ErrRejected
	}
	data, err := io.ReadAll(io.LimitReader(file, artifact.MaxReleaseBytes+1))
	if err != nil || len(data) != int(info.FileSizeLow) {
		return "", artifact.ErrRejected
	}
	return strings.TrimSpace(string(data)), nil
}
