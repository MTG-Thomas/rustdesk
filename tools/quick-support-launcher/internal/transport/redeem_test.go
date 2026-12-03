package transport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const fixtureLink = invitationLink + "0123ABCD"
const fixtureControl = "fixture.bootstrap.payload"
const fixtureCustomerToken = "fixture.customer"

type redemptionTransport func(*http.Request) (*http.Response, error)

func (transport redemptionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func TestRedeemPinsPostAndTransfersExactRecipientOnce(t *testing.T) {
	for _, tt := range []struct {
		name     string
		lifetime time.Duration
		want     error
	}{
		{"lease fits", 10 * time.Minute, nil},
		{"lease exceeds receiver expiry", 4 * time.Minute, ErrRejected},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requested PublicRecipient
			reply := fixtureRedemption(tt.lifetime)
			calls := 0
			transport := redemptionTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodPost || req.URL.String() != origin+"/v1/quick/redeem" ||
					req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Authorization") != "" {
					t.Fatal("unexpected redemption request")
				}
				var input struct {
					Contract  string          `json:"contract"`
					Code      string          `json:"code"`
					Recipient PublicRecipient `json:"recipient"`
				}
				d := json.NewDecoder(req.Body)
				d.DisallowUnknownFields()
				if d.Decode(&input) != nil || input.Contract != redeemContract || input.Code != "0123ABCD" {
					t.Fatal("unexpected redemption contract")
				}
				requested = input.Recipient
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(redemptionJSON(t, reply))),
				}, nil
			})
			result, err := redeem(context.Background(), fixtureLink, transport, func() time.Time { return now })
			if err != nil || calls != 1 {
				t.Fatal("expected one successful redemption")
			}
			defer result.Close()
			if _, _, err := result.TakeHandoff(requestID, now.Add(-time.Second)); err != ErrInvitation {
				t.Fatal("handoff accepted after a backward clock jump")
			}
			if _, _, err := result.TakeHandoff(requestID, now.Add(tt.lifetime)); err != ErrInvitation {
				t.Fatal("handoff accepted at receiver expiry")
			}

			got, p, err := result.TakeHandoff(requestID, now)
			if err != nil || got != reply {
				t.Fatal("handoff did not retain the original receiver binding")
			}
			defer p.Close()
			actual, err := p.PublicKey()
			if err != nil || actual != requested || actual.Kty != "RSA" || actual.E != "AQAB" {
				t.Fatal("handoff changed the recipient key")
			}
			if _, _, err := result.TakeHandoff(otherID, now); err != ErrInvitation {
				t.Fatal("redemption was handed off twice")
			}

			lease, err := p.Accept(encoded(t, encrypted(t, p)), now)
			if err != tt.want {
				t.Fatalf("lease acceptance error = %v, want %v", err, tt.want)
			}
			if lease != nil {
				lease.Close()
			}
		})
	}
}

func TestRedeemNeverFollowsRedirectsOrSendsMalformedLinks(t *testing.T) {
	for _, link := range []string{
		"https://quick-support-api.midtowntg.com/v1/quick/redeem?code=0123ABCD",
		fixtureLink + "&code=4567EFGH",
		fixtureLink + "#other",
		invitationLink + "0123ABCI",
		invitationLink + "%30123ABCD",
	} {
		transport := redemptionTransport(func(req *http.Request) (*http.Response, error) {
			t.Fatal("malformed link reached the transport")
			return nil, ErrInvitation
		})
		if _, err := redeem(context.Background(), link, transport, time.Now); err != ErrInvitation {
			t.Fatal("malformed link was accepted")
		}
	}

	calls := 0
	transport := redemptionTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": {"https://other.example/v1/quick/redeem"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	if _, err := redeem(context.Background(), fixtureLink, transport, time.Now); err != ErrInvitation || calls != 1 {
		t.Fatal("redeem followed a redirect or retried")
	}
}

func TestRedeemDiscardsSuccessAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := redemptionTransport(func(req *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(redemptionJSON(t, fixtureRedemption(time.Minute)))),
		}, nil
	})
	if result, err := redeem(ctx, fixtureLink, transport, time.Now); result != nil || err != ErrInvitation {
		t.Fatal("cancelled redemption produced a handoff")
	}
}

func TestRedemptionResponseRejectsAmbiguousAndExpiredMetadata(t *testing.T) {
	success := redemptionJSON(t, fixtureRedemption(time.Minute))
	expired := redemptionJSON(t, fixtureRedemption(0))
	for _, input := range []string{
		expired,
		strings.TrimSuffix(success, "}") + `,"session_id":"` + otherID + `"}`,
		strings.Replace(success, `"session_id"`, `"Session_ID"`, 1),
		strings.Replace(success, redeemContract, "quick-support-consent/1", 1),
		strings.Replace(success, fixtureControl, "one token segment", 1),
		success + "null",
		strings.Repeat(" ", maxRedeemResponse) + success,
	} {
		if _, _, err := parseRedemptionVersion([]byte(input), now, redeemContract); err != ErrInvitation {
			t.Fatal("invalid response was accepted")
		}
	}
}

func fixtureRedemption(lifetime time.Duration) RedemptionReceipt {
	return RedemptionReceipt{
		Contract: redeemContract, SessionID: session, Generation: otherID,
		ReceiverID: requestID, ExpiresAt: now.Add(lifetime).Unix(),
		Control: fixtureControl, CustomerToken: fixtureCustomerToken,
	}
}

func redemptionJSON(t *testing.T, r RedemptionReceipt) string {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
