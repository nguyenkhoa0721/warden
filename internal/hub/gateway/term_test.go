package gateway_test

import (
	"strconv"
	"testing"

	"warden/internal/hub/gateway/gatewaytest"
)

func TestOnlyMostOfAFleetCanSilenceTheHub(t *testing.T) {
	for _, c := range []struct {
		name          string
		servers, liar int
		ahead         uint64
		steppedDown   bool
	}{
		{"one server alone", 1, 1, 1, false},
		{"two of two", 2, 2, 1, false},
		{"one of three", 3, 1, 1, false},
		{"two of three", 3, 2, 1, true},
		{"a nonsense term", 3, 3, 1 << 40, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := gatewaytest.Start(t, gatewaytest.Options{})
			var agents []*gatewaytest.Agent
			for i := range c.servers {
				a := h.Enroll(t, "s"+strconv.Itoa(i), 1+i)
				a.Connect()
				a.Sync()
				a.Disconnect()
				agents = append(agents, a)
			}
			term, _, err := h.Gateway.Leadership(ctx)
			must(t, err)
			for _, a := range agents[:c.liar] {
				a.Term = term + c.ahead
				a.Connect()
				a.Sync()
			}
			after, _, err := h.Gateway.Leadership(ctx)
			must(t, err)
			if (after != term) != c.steppedDown {
				t.Fatalf("term %d became %d", term, after)
			}
			alerted := len(h.Notifications("term")) > 0
			if alerted != (c.ahead == 1) {
				t.Fatalf("alerted %v", alerted)
			}
		})
	}
}
