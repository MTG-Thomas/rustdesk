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

const fixtureDelivery = "fixture.sealed_delivery"

func fixtureReceiverRedemption(t *testing.T) string {
	t.Helper()
	reply := fixtureRedemption(10 * time.Minute)
	reply.Contract = receiverRedeemContract
	return strings.TrimSuffix(redemptionJSON(t, reply), "}") + `,"delivery_token":"` + fixtureDelivery + `"}`
}

func pickupJSON(t *testing.T, encrypted receipt) string {
	t.Helper()
	return `{"contract":"` + receiverPickupContract + `","generation":"` + otherID + `","lease":` + string(encoded(t, encrypted)) + `}`
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestRedeemedReceiverPicksUpOnlyItsOwnLease(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(string) string
	}{
		{"matching receiver", nil},
		{"different generation", func(s string) string { return strings.Replace(s, otherID, requestID, 1) }},
		{"different session", func(s string) string { return strings.Replace(s, session, otherID, 1) }},
		{"ambiguous lease ID", func(s string) string {
			return strings.Replace(s, `"lease_id":`, `"Lease_ID":"`+otherID+`","lease_id":`, 1)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clock := func() time.Time { return now }
			calls := 0
			var sealed receipt
			worker := redemptionTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodPost || req.Header.Get("Authorization") != "" || req.URL.RawQuery != "" {
					t.Fatal("unexpected Worker request")
				}
				switch req.URL.String() {
				case origin + "/v1/quick/redeem":
					var input struct {
						Contract  string          `json:"contract"`
						Code      string          `json:"code"`
						Recipient PublicRecipient `json:"recipient"`
					}
					if json.NewDecoder(req.Body).Decode(&input) != nil || input.Contract != receiverRedeemContract || input.Code != "0123ABCD" {
						t.Fatal("unexpected invitation contract")
					}
					sealed = encryptedRecipient(t, input.Recipient)
					return jsonResponse(http.StatusOK, fixtureReceiverRedemption(t)), nil
				case origin + "/v1/quick/receiver-lease":
					var input map[string]string
					if json.NewDecoder(req.Body).Decode(&input) != nil || len(input) != 2 ||
						input["contract"] != receiverPickupContract || input["delivery_token"] != fixtureDelivery {
						t.Fatal("unexpected pickup contract")
					}
					if tt.change == nil && calls == 2 {
						return jsonResponse(http.StatusNotFound, "{}"), nil
					}
					body := pickupJSON(t, sealed)
					if tt.change != nil {
						body = tt.change(body)
					}
					return jsonResponse(http.StatusOK, body), nil
				default:
					t.Fatal("unexpected Worker URL")
					return nil, ErrRejected
				}
			})
			ctx := context.Background()
			redemption, err := redeemVersion(ctx, fixtureLink, worker, clock, receiverRedeemContract)
			if err != nil {
				t.Fatal("v2 redemption failed")
			}
			defer redemption.Close()
			if _, _, err := redemption.TakeHandoff(requestID, now); err != ErrInvitation {
				t.Fatal("v2 redemption accepted a caller-selected lease ID")
			}
			reply, lease, err := redemption.awaitReceiverLease(ctx, worker, clock)
			want := 2
			if tt.change == nil {
				want = 3
				if err != nil || lease == nil || reply.SessionID != session || reply.Generation != otherID || reply.Control != fixtureControl {
					t.Fatal("pickup lost the redeemed receiver scope")
				}
				defer lease.Close()
				req := upgrade(t, origin+"/ws/relay")
				if lease.AuthorizeUpgrade(req, now) != nil || req.Header.Get("Authorization") != "Bearer "+syntheticTicket {
					t.Fatal("lease did not decrypt to the original capability")
				}
			} else if err != ErrRejected || lease != nil {
				t.Fatal("unbound pickup created a lease")
			}
			if _, _, err := redemption.awaitReceiverLease(ctx, worker, clock); err != ErrRejected || calls != want {
				t.Fatal("terminal pickup reused the original token")
			}
		})
	}
}

func TestReceiverPickupStopsAtBootstrapDeadline(t *testing.T) {
	at := now
	clock := func() time.Time { return at }
	for _, scenario := range []string{"expired before request", "response at expiry", "close while waiting"} {
		t.Run(scenario, func(t *testing.T) {
			at = now
			calls := 0
			var redemption *Redemption
			worker := redemptionTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return jsonResponse(http.StatusOK, fixtureReceiverRedemption(t)), nil
				}
				if scenario == "close while waiting" {
					redemption.Close()
					return jsonResponse(http.StatusNotFound, "{}"), nil
				}
				sealed := encryptedRecipient(t, publicRecipient(redemption.key))
				at = now.Add(ReceiverBootstrapWindow)
				return jsonResponse(http.StatusOK, pickupJSON(t, sealed)), nil
			})
			var err error
			redemption, err = redeemVersion(context.Background(), fixtureLink, worker, clock, receiverRedeemContract)
			if err != nil {
				t.Fatal(err)
			}
			defer redemption.Close()
			want := 2
			if scenario == "expired before request" {
				at = now.Add(ReceiverBootstrapWindow)
				want = 1
			}
			if _, lease, err := redemption.awaitReceiverLease(context.Background(), worker, clock); err != ErrRejected || lease != nil || calls != want {
				t.Fatal("pickup continued across expiry or close")
			}
		})
	}
}
