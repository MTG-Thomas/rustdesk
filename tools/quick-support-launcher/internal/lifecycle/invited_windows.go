package lifecycle

import (
	"context"
	"time"

	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/artifact"
	"github.com/MTG-Thomas/rustdesk/tools/quick-support-launcher/internal/transport"
)

type ReceiverLaunchScope struct {
	SessionID, Generation, ReceiverID, ProfileNonce string
}

// ReceiverAuthority gets the issuer-signed launch file within startup and
// supplies subsequent signed controls for the same scope until lifetime ends.
// The launcher passes no invitation, customer token or transport secret.
type ReceiverAuthority func(startup, lifetime context.Context, scope ReceiverLaunchScope) (launch string, updates <-chan string, err error)

// RunInvitedReceiver verifies and pins the release before consuming the invite.
// The signed child verifies the launch file, each control and local consent.
func RunInvitedReceiver(parent context.Context, release string, trust artifact.ReleaseTrust, invitation string, authority ReceiverAuthority) error {
	if parent == nil || parent.Err() != nil || authority == nil {
		return ErrStopped
	}
	return withStagedReceiver(parent, release, trust, func(staged stagedReceiver) error {
		deadline := time.Now().Add(transport.ReceiverBootstrapWindow)
		startup, stopStartup := context.WithDeadline(parent, deadline)
		defer stopStartup()
		redemption, err := transport.RedeemForReceiverLease(startup, invitation)
		if err != nil {
			return ErrStopped
		}
		defer redemption.Close()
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
		launch, updates, err := authority(authorizedStartup, lifetime, ReceiverLaunchScope{
			SessionID: receipt.SessionID, Generation: receipt.Generation,
			ReceiverID: receipt.ReceiverID, ProfileNonce: staged.nonce,
		})
		if err != nil || authorizedStartup.Err() != nil || updates == nil {
			return ErrStopped
		}
		controls := initialReceiverControl(lifetime, receipt.Control, updates)
		return runStagedReceiver(lifetime, stopSession, staged, lease, launch, controls, deadline)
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
