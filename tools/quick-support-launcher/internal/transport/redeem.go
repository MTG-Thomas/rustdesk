package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const invitationLink = "mtg-quick-support://redeem?code="
const invitationAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
const redeemContract = "quick-support-redeem/1"
const maxRedeemResponse = 20 * 1024
const maxReceiverLifetime = 24 * time.Hour

var ErrInvitation = errors.New("quick support invitation could not be redeemed")

type Redemption struct {
	mu             sync.Mutex
	reply          RedemptionReceipt
	received       time.Time
	key            *rsa.PrivateKey
	deliveryToken  string
	pickupDeadline time.Time
	cancelPickup   context.CancelFunc
}

// RedemptionReceipt carries the Worker's session metadata and opaque material.
// The child must verify the control signature and obtain receiver-local consent.
type RedemptionReceipt struct {
	Contract      string `json:"contract"`
	SessionID     string `json:"session_id"`
	Generation    string `json:"generation"`
	ReceiverID    string `json:"receiver_id"`
	ExpiresAt     int64  `json:"expires_at"`
	Control       string `json:"control"`
	CustomerToken string `json:"customer_token"`
}

// Redeem posts one invitation to the pinned Worker over HTTPS. On an uncertain
// result the caller must reconcile the invitation instead of resending it.
func Redeem(ctx context.Context, link string) (*Redemption, error) {
	transport := pinnedTransport()
	defer transport.CloseIdleConnections()
	return redeem(ctx, link, transport, time.Now)
}

func redeem(ctx context.Context, link string, transport http.RoundTripper, now func() time.Time) (*Redemption, error) {
	return redeemVersion(ctx, link, transport, now, redeemContract)
}

func redeemVersion(ctx context.Context, link string, transport http.RoundTripper, now func() time.Time, contract string) (*Redemption, error) {
	return redeemWithProof(ctx, link, transport, now, contract, nil)
}

func redeemWithProof(ctx context.Context, link string, transport http.RoundTripper, now func() time.Time, contract string, proof *receiverProofRegistration) (*Redemption, error) {
	code, ok := strings.CutPrefix(link, invitationLink)
	if !ok || len(code) != 8 || ctx == nil || ctx.Err() != nil {
		return nil, ErrInvitation
	}
	for i := range len(code) {
		if strings.IndexByte(invitationAlphabet, code[i]) < 0 {
			return nil, ErrInvitation
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, ErrInvitation
	}
	body, err := json.Marshal(struct {
		Contract  string                     `json:"contract"`
		Code      string                     `json:"code"`
		Recipient PublicRecipient            `json:"recipient"`
		Proof     *receiverProofRegistration `json:"receiver_auth,omitempty"`
	}{contract, code, publicRecipient(key), proof})
	if err != nil {
		return nil, ErrInvitation
	}

	started := now()
	raw, _, err := postInvitationJSON(ctx, transport, "/v1/quick/redeem", body, maxRedeemResponse)
	if err != nil {
		return nil, err
	}
	received := now()
	reply, token, err := parseRedemptionVersion(raw, received, contract)
	if err != nil {
		return nil, err
	}
	result := &Redemption{reply: reply, received: received, key: key}
	if hasReceiverPickup(contract) {
		// The Worker starts its control window after our request starts.
		deadline := started.Add(ReceiverBootstrapWindow)
		expiry := time.Unix(reply.ExpiresAt, 0)
		if expiry.Before(deadline) {
			deadline = started.Add(expiry.Sub(started))
		}
		if received.Before(started) || !received.Before(deadline) {
			return nil, ErrInvitation
		}
		result.deliveryToken = token
		result.pickupDeadline = deadline
	}
	return result, nil
}

func postInvitationJSON(ctx context.Context, transport http.RoundTripper, path string, body []byte, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, ErrInvitation
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, 0, ErrInvitation
	}
	defer response.Body.Close()
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || contentType != "application/json" {
		return nil, response.StatusCode, ErrInvitation
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || ctx.Err() != nil || int64(len(raw)) > limit {
		return nil, response.StatusCode, ErrInvitation
	}
	return raw, response.StatusCode, nil
}

func parseRedemptionVersion(raw []byte, now time.Time, contract string) (RedemptionReceipt, string, error) {
	var reply RedemptionReceipt
	if len(raw) > maxRedeemResponse {
		return reply, "", ErrInvitation
	}
	probe := json.NewDecoder(bytes.NewReader(raw))
	if err := uniqueObject(probe, 0); err != nil {
		return reply, "", ErrInvitation
	}
	if _, err := probe.Token(); err != io.EOF {
		return reply, "", ErrInvitation
	}

	names := []string{"contract", "session_id", "generation", "receiver_id", "expires_at", "control", "customer_token"}
	if hasReceiverPickup(contract) {
		names = append(names, "delivery_token")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return reply, "", ErrInvitation
	}
	for _, name := range names {
		if _, exists := fields[name]; !exists {
			return reply, "", ErrInvitation
		}
	}
	if json.Unmarshal(raw, &reply) != nil {
		return RedemptionReceipt{}, "", ErrInvitation
	}
	expiry := time.Unix(reply.ExpiresAt, 0)
	if reply.Contract != contract || !validID(reply.SessionID) || !validID(reply.Generation) ||
		!validID(reply.ReceiverID) || !expiry.After(now) || expiry.After(now.Add(maxReceiverLifetime)) ||
		!compactFields(reply.Control, 3, 16384) || !compactFields(reply.CustomerToken, 2, 512) {
		return RedemptionReceipt{}, "", ErrInvitation
	}
	var token string
	if hasReceiverPickup(contract) &&
		(json.Unmarshal(fields["delivery_token"], &token) != nil || !compactFields(token, 2, 512)) {
		return RedemptionReceipt{}, "", ErrInvitation
	}
	return reply, token, nil
}

// compactFields checks only bounded wire syntax. Signature verification belongs
// to the holder of the independently pinned issuer configuration.
func compactFields(value string, count, limit int) bool {
	if len(value) > limit || strings.Count(value, ".") != count-1 {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if len(part) == 0 || strings.IndexFunc(part, func(ch rune) bool {
			return !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')
		}) >= 0 {
			return false
		}
	}
	return true
}

// TakeHandoff transfers the recipient to an exact session and lease request.
// The caller still needs an independently authorized, encrypted lease receipt.
func (r *Redemption) TakeHandoff(requestID string, now time.Time) (RedemptionReceipt, *Pending, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	expiry := time.Unix(r.reply.ExpiresAt, 0)
	deadline := r.received.Add(expiry.Sub(r.received))
	if r.key == nil || r.reply.Contract != redeemContract || !validID(requestID) || !now.Before(deadline) ||
		now.Round(0).Before(r.received.Round(0)) {
		return RedemptionReceipt{}, nil, ErrInvitation
	}

	reply := r.reply
	pending := &Pending{key: r.key, sessionID: reply.SessionID, leaseID: requestID, created: now, hardExpiry: expiry}
	r.reply = RedemptionReceipt{}
	r.key = nil
	return reply, pending, nil
}

func (r *Redemption) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancelPickup != nil {
		r.cancelPickup()
	}
	r.reply = RedemptionReceipt{}
	r.key = nil
	r.deliveryToken = ""
}

func (r *Redemption) String() string   { return "QuickSupportRedemption(redacted)" }
func (r *Redemption) GoString() string { return r.String() }
