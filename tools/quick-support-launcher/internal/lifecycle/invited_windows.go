package lifecycle

import (
	"context"
	"time"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/transport"
)

// RunInvitedReceiver verifies and pins the release before consuming the invite.
// The signed child verifies the launch file, each control and local consent.
func RunInvitedReceiver(parent context.Context, release string, trust artifact.ReleaseTrust, invitation string) error {
	if parent == nil || parent.Err() != nil {
		return ErrStopped
	}
	return withStagedReceiver(parent, release, trust, func(staged stagedReceiver) error {
		deadline := time.Now().Add(transport.ReceiverBootstrapWindow)
		startup, stopStartup := context.WithDeadline(parent, deadline)
		defer stopStartup()
		redemption, authority, err := transport.RedeemControlled(startup, invitation, staged.nonce)
		if err != nil {
			return ErrStopped
		}
		defer redemption.Close()
		defer authority.Close()
		receipt, lease, err := redemption.AwaitReceiverLease(startup)
		if err != nil {
			return ErrStopped
		}
		defer lease.Close()
		lifetime, stopSession, err := lease.Bind(parent)
		if err != nil {
			return ErrStopped
		}
		defer stopSession()
		authorizedStartup, stopAuthorization := context.WithDeadline(lifetime, deadline)
		defer stopAuthorization()
		launch, updates, err := authority.Open(authorizedStartup, lifetime)
		if err != nil || authorizedStartup.Err() != nil || updates == nil {
			return ErrStopped
		}
		seed := authority.TakeNativeSeed()
		if seed == nil {
			return ErrStopped
		}
		defer clear(seed[:])
		controls := initialReceiverControl(lifetime, receipt.Control, updates)
		return runStagedReceiver(lifetime, stopSession, staged, lease, launch, controls, deadline, seed)
	})
}

func initialReceiverControl(ctx context.Context, bootstrap string, updates <-chan string) <-chan string {
	source := make(chan string, 1)
	source <- bootstrap
	go func() {
		defer close(source)
		for {
			select {
			case <-ctx.Done():
				return
			case control, ok := <-updates:
				if !ok {
					return
				}
				select {
				case <-ctx.Done():
					return
				case source <- control:
				}
			}
		}
	}()
	return source
}
