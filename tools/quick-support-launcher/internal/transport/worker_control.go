package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const controlRedeemContract = "quick-support-redeem/3"
const receiverControlContract = "quick-support-receiver-control/1"
const renewBeforeExpiry = 30 * time.Second

type receiverProofRegistration struct {
	PublicKey    string `json:"public_key"`
	ProfileNonce string `json:"profile_nonce"`
	Transport    string `json:"transport"`
	NativeKey    string `json:"native_key"`
}

type ReceiverControl struct {
	mu          sync.Mutex
	private     ed25519.PrivateKey
	scope       receiverControlScope
	nativeSeed  *[ed25519.SeedSize]byte
	launchReady bool
}

type receiverControlScope struct {
	session, generation, receiver, profile, delivery, nativeKey string
	expires                                                     time.Time
}

func hasReceiverPickup(contract string) bool {
	return contract == receiverRedeemContract || contract == controlRedeemContract
}

// RedeemControlled binds a separate, ephemeral proof key to the private profile.
// The caller closes both handles if invitation pickup or launch fails.
func RedeemControlled(ctx context.Context, link, profile string) (*Redemption, *ReceiverControl, error) {
	client := pinnedTransport()
	defer client.CloseIdleConnections()
	return redeemControlled(ctx, link, profile, client, time.Now)
}

func redeemControlled(ctx context.Context, link, profile string, client http.RoundTripper, now func() time.Time) (*Redemption, *ReceiverControl, error) {
	if len(profile) != 64 || strings.ToLower(profile) != profile {
		return nil, nil, ErrInvitation
	}
	if _, err := hex.DecodeString(profile); err != nil {
		return nil, nil, ErrInvitation
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, ErrInvitation
	}
	nativePublic, nativePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		clear(private)
		return nil, nil, ErrInvitation
	}
	defer clear(nativePrivate)
	nativeKey := base64.RawURLEncoding.EncodeToString(nativePublic)
	redemption, err := redeemWithProof(ctx, link, client, now, controlRedeemContract, &receiverProofRegistration{
		PublicKey: base64.RawURLEncoding.EncodeToString(public), ProfileNonce: profile,
		Transport: "paired", NativeKey: nativeKey,
	})
	if err != nil {
		clear(private)
		return nil, nil, err
	}
	receipt := redemption.reply
	nativeSeed := new([ed25519.SeedSize]byte)
	copy(nativeSeed[:], nativePrivate[:ed25519.SeedSize])
	return redemption, &ReceiverControl{private: private, nativeSeed: nativeSeed, scope: receiverControlScope{
		session: receipt.SessionID, generation: receipt.Generation, receiver: receipt.ReceiverID,
		profile: profile, delivery: redemption.deliveryToken, nativeKey: nativeKey,
		expires: time.Unix(receipt.ExpiresAt, 0),
	}}, nil
}

func (c *ReceiverControl) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.private)
	c.private = nil
	if c.nativeSeed != nil {
		clear(c.nativeSeed[:])
		c.nativeSeed = nil
	}
	c.launchReady = false
	c.scope = receiverControlScope{}
}

// TakeNativeSeed moves the session's private seed to the verified child pipe.
func (c *ReceiverControl) TakeNativeSeed() *[ed25519.SeedSize]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.launchReady {
		return nil
	}
	seed := c.nativeSeed
	c.nativeSeed = nil
	return seed
}

func (c *ReceiverControl) String() string   { return "QuickSupportReceiverControl(redacted)" }
func (c *ReceiverControl) GoString() string { return c.String() }

// Open consumes the proof handle. It returns the signed launch file and a
// channel of ordered controls. An ambiguous request or expired control closes
// the channel. The child remains responsible for signature and consent checks.
func (c *ReceiverControl) Open(startup, lifetime context.Context) (string, <-chan string, error) {
	client := pinnedTransport()
	return c.open(startup, lifetime, client, client.CloseIdleConnections, time.Now)
}

func (c *ReceiverControl) open(startup, lifetime context.Context, client http.RoundTripper, closeIdle func(), now func() time.Time) (string, <-chan string, error) {
	c.mu.Lock()
	scope, private := c.scope, c.private
	c.scope, c.private = receiverControlScope{}, nil
	c.mu.Unlock()
	if private == nil || startup == nil || lifetime == nil || startup.Err() != nil || lifetime.Err() != nil {
		clear(private)
		closeIdle()
		return "", nil, ErrRejected
	}
	leaseDeadline, ok := lifetime.Deadline()
	if !ok {
		clear(private)
		closeIdle()
		return "", nil, ErrRejected
	}
	launch, expires, err := scope.request(startup, client, private, "launch", 1, now)
	if err != nil || lifetime.Err() != nil {
		clear(private)
		closeIdle()
		return "", nil, ErrRejected
	}
	c.mu.Lock()
	c.launchReady = c.nativeSeed != nil
	c.mu.Unlock()
	updates := make(chan string)
	go func() {
		defer close(updates)
		defer clear(private)
		defer closeIdle()
		for sequence := int64(2); lifetime.Err() == nil; sequence++ {
			if expires.Unix() >= leaseDeadline.Unix() {
				break
			}
			timer := time.NewTimer(expires.Sub(now()) - renewBeforeExpiry)
			select {
			case <-lifetime.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			wait, finish := context.WithTimeout(lifetime, expires.Sub(now()))
			control, next, err := scope.request(wait, client, private, "renew", sequence, now)
			if err != nil || !next.After(expires) {
				finish()
				return
			}
			select {
			case <-wait.Done():
				finish()
				return
			case updates <- control:
				finish()
				expires = next
			}
		}
		// The last control covers the remainder of the transport lease.
		<-lifetime.Done()
	}()
	return launch, updates, nil
}

func (s receiverControlScope) request(ctx context.Context, client http.RoundTripper, private ed25519.PrivateKey, action string, sequence int64, now func() time.Time) (string, time.Time, error) {
	if ctx.Err() != nil {
		return "", time.Time{}, ErrRejected
	}
	message := strings.Join([]string{receiverControlContract, action, s.delivery, s.profile, strconv.FormatInt(sequence, 10)}, "\n")
	proof := base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, []byte(message)))
	body, err := json.Marshal(struct {
		Contract     string `json:"contract"`
		Action       string `json:"action"`
		Delivery     string `json:"delivery_token"`
		ProfileNonce string `json:"profile_nonce"`
		Sequence     int64  `json:"sequence"`
		Proof        string `json:"proof"`
	}{receiverControlContract, action, s.delivery, s.profile, sequence, proof})
	if err != nil {
		return "", time.Time{}, ErrRejected
	}
	raw, _, err := postInvitationJSON(ctx, client, "/v1/quick/receiver-control", body, maxRedeemResponse)
	if err != nil {
		return "", time.Time{}, ErrRejected
	}
	return s.parse(raw, action, sequence, now())
}

func (s receiverControlScope) parse(raw []byte, action string, sequence int64, now time.Time) (string, time.Time, error) {
	probe := json.NewDecoder(bytes.NewReader(raw))
	if err := uniqueObject(probe, 0); err != nil {
		return "", time.Time{}, ErrRejected
	}
	if _, err := probe.Token(); err != io.EOF {
		return "", time.Time{}, ErrRejected
	}
	field, limit := "control", 16384
	if action == "launch" {
		field, limit = "launch", 4096
	}
	var fields map[string]json.RawMessage
	var token, contract, generation string
	var returnedSequence int64
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 4 ||
		json.Unmarshal(fields["contract"], &contract) != nil || contract != receiverControlContract ||
		json.Unmarshal(fields["generation"], &generation) != nil || generation != s.generation ||
		json.Unmarshal(fields["sequence"], &returnedSequence) != nil || returnedSequence != sequence ||
		json.Unmarshal(fields[field], &token) != nil || !compactFields(token, 3, limit) {
		return "", time.Time{}, ErrRejected
	}
	// Only use these unverified claims to bound scheduling and reject mismatches.
	// The child authenticates the signature against the release-pinned issuer.
	payload, err := base64.RawURLEncoding.Strict().DecodeString(strings.Split(token, ".")[1])
	var claims struct {
		Session    string `json:"session_id"`
		Generation string `json:"generation"`
		Receiver   string `json:"receiver_id"`
		Profile    string `json:"profile_nonce"`
		NativeKey  string `json:"native_key"`
		Action     string `json:"action"`
		Sequence   int64  `json:"sequence"`
		Expires    int64  `json:"exp"`
	}
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Session != s.session ||
		claims.Generation != s.generation || claims.Receiver != s.receiver ||
		(action == "launch" && (claims.Profile != s.profile || claims.NativeKey != s.nativeKey)) ||
		(action == "renew" && (claims.Action != action || claims.Sequence != sequence)) {
		return "", time.Time{}, ErrRejected
	}
	expires := time.Unix(claims.Expires, 0)
	if !expires.After(now) || expires.After(s.expires) || expires.After(now.Add(ReceiverBootstrapWindow)) {
		return "", time.Time{}, ErrRejected
	}
	return token, expires, nil
}
