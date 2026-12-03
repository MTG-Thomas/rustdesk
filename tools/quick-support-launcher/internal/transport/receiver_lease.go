package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const receiverRedeemContract = "quick-support-redeem/2"
const receiverPickupContract = "quick-support-receiver-lease/1"

// ReceiverBootstrapWindow matches the authority's maximum initial control lifetime.
const ReceiverBootstrapWindow = 60 * time.Second
const receiverPickupInterval = 8 * time.Second
const maxReceiverPickupResponse = 10 * 1024

// RedeemForReceiverLease opts into authority delivery. An uncertain redemption
// requires reconciliation, since issuing another POST could consume the code.
func RedeemForReceiverLease(ctx context.Context, link string) (*Redemption, error) {
	transport := pinnedTransport()
	defer transport.CloseIdleConnections()
	return redeemVersion(ctx, link, transport, time.Now, receiverRedeemContract)
}

// AwaitReceiverLease consumes the original recipient once. Only the Worker's
// uniform 404 response is retried, within the original bootstrap window and
// below its per-address request budget. Pickup never prepares transport.
func (r *Redemption) AwaitReceiverLease(ctx context.Context) (RedemptionReceipt, *Lease, error) {
	transport := pinnedTransport()
	defer transport.CloseIdleConnections()
	return r.awaitReceiverLease(ctx, transport, time.Now)
}

func (r *Redemption) awaitReceiverLease(parent context.Context, transport http.RoundTripper, now func() time.Time) (RedemptionReceipt, *Lease, error) {
	if parent == nil || parent.Err() != nil {
		return RedemptionReceipt{}, nil, ErrRejected
	}
	started := now()
	r.mu.Lock()
	if r.key == nil || r.deliveryToken == "" || r.cancelPickup != nil ||
		started.Before(r.received) || !started.Before(r.pickupDeadline) {
		r.mu.Unlock()
		return RedemptionReceipt{}, nil, ErrRejected
	}
	deadline := r.pickupDeadline
	ctx, cancel := context.WithTimeout(parent, deadline.Sub(started))
	r.cancelPickup = cancel
	reply, token := r.reply, r.deliveryToken
	r.mu.Unlock()
	defer r.Close()

	body, err := json.Marshal(struct {
		Contract      string `json:"contract"`
		DeliveryToken string `json:"delivery_token"`
	}{receiverPickupContract, token})
	if err != nil {
		return RedemptionReceipt{}, nil, ErrRejected
	}
	for ctx.Err() == nil {
		at := now()
		if at.Before(started) || !at.Before(deadline) {
			break
		}
		raw, status, err := postInvitationJSON(ctx, transport, "/v1/quick/receiver-lease", body, maxReceiverPickupResponse)
		if err == nil {
			lease, err := r.acceptPickup(ctx, reply, raw, now())
			if err == nil && ctx.Err() == nil && now().Before(deadline) {
				return reply, lease, nil
			}
			if lease != nil {
				lease.Close()
			}
			break
		}
		if status != http.StatusNotFound || !now().Add(receiverPickupInterval).Before(deadline) {
			break
		}
		timer := time.NewTimer(receiverPickupInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return RedemptionReceipt{}, nil, ErrRejected
}

func (r *Redemption) acceptPickup(ctx context.Context, redemption RedemptionReceipt, raw []byte, now time.Time) (*Lease, error) {
	probe := json.NewDecoder(bytes.NewReader(raw))
	if err := uniqueObject(probe, 0); err != nil {
		return nil, ErrRejected
	}
	if _, err := probe.Token(); err != io.EOF {
		return nil, ErrRejected
	}
	var fields map[string]json.RawMessage
	var contract, generation string
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 ||
		json.Unmarshal(fields["contract"], &contract) != nil || contract != receiverPickupContract ||
		json.Unmarshal(fields["generation"], &generation) != nil || generation != redemption.Generation {
		return nil, ErrRejected
	}
	sealed := fields["lease"]
	var leaseFields map[string]json.RawMessage
	if json.Unmarshal(sealed, &leaseFields) != nil || len(leaseFields) != 7 {
		return nil, ErrRejected
	}
	routeField := "rendezvous_url"
	if r.pairedRelay {
		routeField = "mode"
	}
	for _, required := range [...]string{"session_id", "lease_id", "expires_at", "qualified", routeField, "relay_url", "envelope"} {
		if _, ok := leaseFields[required]; !ok {
			return nil, ErrRejected
		}
	}
	var envelopeFields map[string]json.RawMessage
	var leaseID string
	if json.Unmarshal(leaseFields["envelope"], &envelopeFields) != nil || len(envelopeFields) != 3 ||
		envelopeFields["algorithm"] == nil || envelopeFields["ciphertext"] == nil || envelopeFields["label"] == nil ||
		json.Unmarshal(leaseFields["lease_id"], &leaseID) != nil || !validID(leaseID) {
		return nil, ErrRejected
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.key == nil || ctx.Err() != nil || now.Before(r.received) || !now.Before(r.pickupDeadline) {
		return nil, ErrRejected
	}
	pending := &Pending{
		key: r.key, sessionID: redemption.SessionID, leaseID: leaseID,
		created: r.received, hardExpiry: time.Unix(redemption.ExpiresAt, 0), pairedRelay: r.pairedRelay,
	}
	lease, err := pending.Accept(sealed, now)
	if err != nil {
		return nil, err
	}
	r.key = nil
	r.deliveryToken = ""
	return lease, nil
}
