package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWorkerAuthorityBindsLaunchAndRenewalToStagedProfile(t *testing.T) {
	for _, scenario := range []string{"renewal", "revoked", "wrong generation", "wrong native key", "legacy pickup"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			profile := strings.Repeat("a", 64)
			var receiverKey, nativePublic []byte
			var sealed receipt
			var called int
			client := redemptionTransport(func(req *http.Request) (*http.Response, error) {
				called++
				if req.Method != http.MethodPost || req.Header.Get("Authorization") != "" || req.URL.RawQuery != "" {
					t.Error("unexpected Worker request")
					return nil, ErrRejected
				}
				switch req.URL.String() {
				case origin + "/v1/quick/redeem":
					var input struct {
						Contract  string                    `json:"contract"`
						Recipient PublicRecipient           `json:"recipient"`
						Auth      receiverProofRegistration `json:"receiver_auth"`
					}
					if json.NewDecoder(req.Body).Decode(&input) != nil || input.Contract != controlRedeemContract ||
						input.Auth.ProfileNonce != profile || input.Auth.Transport != "paired" {
						t.Error("redemption did not register the staged profile")
						return nil, ErrRejected
					}
					var err error
					receiverKey, err = base64.RawURLEncoding.DecodeString(input.Auth.PublicKey)
					if err != nil || len(receiverKey) != ed25519.PublicKeySize {
						t.Error("expected an ephemeral receiver proof key")
						return nil, ErrRejected
					}
					nativePublic, err = base64.RawURLEncoding.DecodeString(input.Auth.NativeKey)
					if err != nil || len(nativePublic) != ed25519.PublicKeySize || bytes.Equal(receiverKey, nativePublic) {
						t.Error("expected a separate native receiver identity")
						return nil, ErrRejected
					}
					sealed = encryptedRecipient(t, input.Recipient)
					if scenario != "legacy pickup" {
						sealed.Mode, sealed.RendezvousURL = pairedRelayMode, ""
					}
					body := strings.Replace(fixtureReceiverRedemption(t), receiverRedeemContract, controlRedeemContract, 1)
					return jsonResponse(http.StatusOK, body), nil
				case origin + "/v1/quick/receiver-lease":
					return jsonResponse(http.StatusOK, pickupJSON(t, sealed)), nil
				case origin + "/v1/quick/receiver-control":
					var input struct {
						Contract string `json:"contract"`
						Action   string `json:"action"`
						Token    string `json:"delivery_token"`
						Profile  string `json:"profile_nonce"`
						Sequence int64  `json:"sequence"`
						Proof    string `json:"proof"`
					}
					if json.NewDecoder(req.Body).Decode(&input) != nil || input.Contract != receiverControlContract ||
						input.Token != fixtureDelivery || input.Profile != profile ||
						(called == 3 && (input.Action != "launch" || input.Sequence != 1)) ||
						(called == 4 && (input.Action != "renew" || input.Sequence != 2)) {
						t.Error("unexpected control proof scope or sequence")
						return nil, ErrRejected
					}
					proof, err := base64.RawURLEncoding.DecodeString(input.Proof)
					message := strings.Join([]string{input.Contract, input.Action, input.Token, input.Profile, strconv.FormatInt(input.Sequence, 10)}, "\n")
					if err != nil || !ed25519.Verify(receiverKey, []byte(message), proof) {
						t.Error("proof did not authenticate the exact request")
						return nil, ErrRejected
					}
					if scenario == "revoked" && called == 4 {
						return jsonResponse(http.StatusNotFound, "{}"), nil
					}
					generation := otherID
					if scenario == "wrong generation" {
						generation = requestID
					}
					field, expiry := "launch", now.Add(29*time.Second)
					if called == 4 {
						field, expiry = "control", now.Add(59*time.Second)
					}
					nativeKey := base64.RawURLEncoding.EncodeToString(nativePublic)
					if scenario == "wrong native key" {
						nativeKey = base64.RawURLEncoding.EncodeToString(receiverKey)
					}
					body, err := json.Marshal(map[string]any{
						"contract": receiverControlContract, "generation": generation, "sequence": input.Sequence,
						field: fixtureIssuerToken(t, profile, nativeKey, input.Action, input.Sequence, expiry),
					})
					if err != nil {
						t.Error(err)
						return nil, ErrRejected
					}
					return jsonResponse(http.StatusOK, string(body)), nil
				default:
					t.Error("unexpected Worker route")
					return nil, ErrRejected
				}
			})
			clock := func() time.Time { return now }
			redemption, issuer, err := redeemControlled(ctx, fixtureLink, profile, client, clock)
			if err != nil {
				t.Fatal(err)
			}
			defer redemption.Close()
			defer issuer.Close()
			_, lease, err := redemption.awaitReceiverLease(ctx, client, clock)
			if scenario == "legacy pickup" {
				if err != ErrRejected || lease != nil {
					t.Fatal("paired invitation accepted a legacy rendezvous receipt")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			if !lease.PairedRelay() ||
				lease.AuthorizeUpgrade(upgrade(t, origin+"/ws/id"), now) != ErrRejected ||
				lease.AuthorizeUpgrade(upgrade(t, origin+"/ws/relay"), now) != nil {
				t.Fatal("paired lease admitted a route outside the relay")
			}
			launch, updates, err := issuer.open(ctx, ctx, client, func() {}, clock)
			if scenario == "wrong generation" || scenario == "wrong native key" {
				if err != ErrRejected || updates != nil || launch != "" || issuer.TakeNativeSeed() != nil {
					t.Fatal("startup accepted a mismatched receiver binding")
				}
				return
			}
			if err != nil || launch == "" {
				t.Fatal("failed to obtain scope-bound launch configuration", err)
			}
			seed := issuer.TakeNativeSeed()
			if seed == nil {
				t.Fatal("accepted launch did not yield a native seed")
			}
			nativePrivate := ed25519.NewKeyFromSeed(seed[:])
			if !bytes.Equal(nativePrivate[ed25519.SeedSize:], nativePublic) || issuer.TakeNativeSeed() != nil {
				t.Fatal("private handoff was mismatched or reusable")
			}
			clear(nativePrivate)
			clear(seed[:])
			select {
			case update, active := <-updates:
				if scenario == "renewal" && (!active || update == "") {
					t.Fatal("valid renewal did not reach the control stream")
				}
				if scenario == "revoked" && active {
					t.Fatal("terminal authority denial kept the control stream open")
				}
			case <-ctx.Done():
				t.Fatal("control stream stalled")
			}
			if _, _, err := issuer.open(ctx, ctx, client, func() {}, clock); err != ErrRejected {
				t.Fatal("proof handle could open a second launch")
			}
		})
	}
}

func fixtureIssuerToken(t *testing.T, profile, nativeKey, action string, sequence int64, expires time.Time) string {
	t.Helper()
	claims, err := json.Marshal(map[string]any{
		"session_id": session, "generation": otherID, "receiver_id": requestID,
		"profile_nonce": profile, "native_key": nativeKey, "action": action, "sequence": sequence, "exp": expires.Unix(),
	})
	if err != nil {
		t.Error(err)
		return ""
	}
	encoding := base64.RawURLEncoding
	message := encoding.EncodeToString([]byte(`{"alg":"EdDSA"}`)) + "." + encoding.EncodeToString(claims)
	fixture := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	return message + "." + encoding.EncodeToString(ed25519.Sign(fixture, []byte(message)))
}
