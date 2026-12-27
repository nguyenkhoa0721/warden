package detect

import (
	"fmt"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

func ruleLoginAfterFailures() Rule {
	fails := func(n int, ip string) []*wardenv1.Event {
		var out []*wardenv1.Event
		for range n {
			out = append(out, ev(core.EventLoginFailed, "", core.AttrUser, "root", core.AttrSourceIP, ip))
		}
		return out
	}
	success := ev(core.EventLoginSucceeded, "", core.AttrUser, "deploy", core.AttrSourceIP, "192.0.2.1")
	return Rule{
		ID: "login.after_failures", Severity: critical,
		Match: func(in *Input) (Finding, bool) {
			ip, ok := in.sourceIP()
			if !ok || !in.is(core.EventLoginSucceeded) {
				return Finding{}, false
			}
			attempts, _ := in.state.failures.get(in.ServerID + "\x00" + ip.String())
			n := 0
			for _, a := range attempts {
				if d := in.At.Sub(a.at); d >= 0 && d <= Window {
					n++
				}
			}
			// The agent saw the lines that rate limiting kept from the hub.
			if max(n, in.recentFailures()) < failuresBeforeSuccess {
				return Finding{}, false
			}
			return Finding{
				Subject: ip.String(),
				Title:   fmt.Sprintf("Successful login as user %s from %s after many failed attempts", quote(in.attr(core.AttrUser)), ip),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must: []Example{
			{Name: "five failures", Prior: fails(5, "192.0.2.1"), Event: success},
			{Name: "counted by the agent", Event: ev(core.EventLoginSucceeded, "", core.AttrSourceIP, "192.0.2.1", attrRecentFailures, "5")},
		},
		MustNot: []Example{{Name: "four failures", Prior: fails(4, "192.0.2.1"), Event: success}, {Name: "other source", Prior: fails(9, "192.0.2.2"), Event: success}},
	}
}
