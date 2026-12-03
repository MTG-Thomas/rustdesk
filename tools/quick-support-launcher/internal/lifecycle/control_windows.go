package lifecycle

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/contained"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/privateipc"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/receivercontrol"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/transport"
	"golang.org/x/sys/windows"
)

// RunWithReceiverControl adds a dedicated issuer-envelope pipe and retained
// parent handoff. Source controls are opaque here: the qualified receiver must
// verify them and require separate real local consent before privileged dispatch.
// The existing Run path is unchanged; this API is not a default entry point.
func RunWithReceiverControl(parent context.Context, release string, trust artifact.ReleaseTrust, lease *transport.Lease, controls <-chan string, configuration func(context.Context, string) (string, error)) error {
	if lease == nil {
		return ErrStopped
	}
	defer lease.Close()
	if controls == nil || configuration == nil {
		return ErrStopped
	}
	ctx, cancel, err := lease.Bind(parent)
	if err != nil {
		return ErrStopped
	}
	defer cancel()
	return withStagedReceiver(ctx, release, trust, func(staged stagedReceiver) error {
		launch, err := configuration(ctx, staged.nonce)
		if err != nil {
			return ErrStopped
		}
		return runStagedReceiver(ctx, cancel, staged, lease, launch, controls, time.Time{}, nil)
	})
}

func runStagedReceiver(ctx context.Context, cancel context.CancelFunc, staged stagedReceiver, lease *transport.Lease, launch string, controls <-chan string, startupDeadline time.Time, seed *[32]byte) (result error) {
	if lease.PairedRelay() != (seed != nil) || len(launch) == 0 || len(launch) > 4096 || controls == nil || ctx.Err() != nil ||
		(!startupDeadline.IsZero() && !time.Now().Before(startupDeadline)) {
		return ErrStopped
	}
	launchPath, err := staged.directory.FilePath("receiver-launch.jwt")
	if err != nil {
		return ErrStopped
	}
	launchFile, err := os.OpenFile(launchPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrStopped
	}
	n, writeErr := launchFile.WriteString(launch)
	closeErr := launchFile.Close()
	if writeErr != nil || closeErr != nil || n != len(launch) {
		return ErrStopped
	}
	control, err := privateipc.New()
	if err != nil {
		return ErrStopped
	}
	defer control.Close()
	routes := []transport.Route{transport.Rendezvous, transport.Relay}
	if lease.PairedRelay() {
		routes = []transport.Route{transport.Relay}
	}
	pipes := make([]*privateipc.Pipe, len(routes))
	sockets := make([]bridge, len(routes))
	defer func() {
		for i := range pipes {
			if sockets[i] != nil {
				sockets[i].Close()
			}
			if pipes[i] != nil {
				pipes[i].Close()
			}
		}
	}()
	for i, route := range routes {
		pipes[i], err = privateipc.New()
		if err != nil {
			return ErrStopped
		}
		sockets[i], err = lease.DialBefore(ctx, route, startupDeadline)
		if err != nil {
			return ErrStopped
		}
	}
	profile, err := staged.directory.ProfileHandle()
	if err != nil {
		return ErrStopped
	}
	args := []string{"--quick-support-private-relay", pipes[0].Path()}
	if !lease.PairedRelay() {
		args = []string{"--quick-support-private-pipes", pipes[0].Path(), pipes[1].Path()}
	}
	args = append(args, "--quick-support-control-pipe", control.Path())
	child, err := contained.StartSuspendedWithProfile(ctx, staged.executable, args, staged.path, profile)
	profileErr := windows.CloseHandle(profile)
	if profileErr != nil && child != nil {
		child.Close()
		return ErrStopped
	}
	if err != nil || profileErr != nil {
		return ErrStopped
	}
	defer func() {
		if child.Close() != nil {
			result = errors.Join(result, ErrStopped)
		}
	}()
	if !startupDeadline.IsZero() && !time.Now().Before(startupDeadline) {
		return ErrStopped
	}
	handle, err := child.ProcessHandle()
	if err != nil {
		return ErrStopped
	}
	defer windows.CloseHandle(handle)
	return serveReceiverRoutes(ctx, cancel, child, handle, pipes, sockets, control, controls, seed)
}

func serveReceiverControl(ctx context.Context, cancel context.CancelFunc, child *contained.Child, handle windows.Handle, pipes [2]*privateipc.Pipe, sockets [2]bridge, control *privateipc.Pipe, source <-chan string) error {
	return serveReceiverRoutes(ctx, cancel, child, handle, pipes[:], sockets[:], control, source, nil)
}

func serveReceiverRoutes(ctx context.Context, cancel context.CancelFunc, child *contained.Child, handle windows.Handle, pipes []*privateipc.Pipe, sockets []bridge, control *privateipc.Pipe, source <-chan string, seed *[32]byte) error {
	var preface *[32]byte
	if seed != nil {
		preface = new([32]byte)
		copy(preface[:], seed[:])
		clear(seed[:])
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		if preface != nil {
			defer clear(preface[:])
		}
		connection, err := control.AcceptChild(ctx, handle)
		if err == nil {
			if preface == nil {
				receivercontrol.Forward(ctx, connection, source)
			} else {
				receivercontrol.ForwardPaired(ctx, connection, source, preface)
			}
		}
	}()
	serveRoutes(ctx, cancel, child, handle, pipes, sockets)
	cancel()
	control.Close()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		return ErrStopped
	case <-timer.C:
		return ErrStopped
	}
}
