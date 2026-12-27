package detect

import (
	"fmt"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

// peerFailureWindow is how close together the failures of one server against
// another must be.
const peerFailureWindow = 10 * time.Minute

// Servers are never banned from one another, so this is what stands in for the
// ban: the server the attempts come from is named to a person.
func rulePeerLogins() Rule {
	failed := func(port string) *wardenv1.Event {
		return ev(core.EventLoginFailed, "", core.AttrUser, "root", core.AttrMethod, "password",
			core.AttrSourceIP, "192.0.2.9", core.AttrPort, port)
	}
	prior := []*wardenv1.Event{failed("1"), failed("2"), failed("3"), failed("4")}
	peer := StaticContext{Peers: map[string]string{"192.0.2.9": "web"}}
	return Rule{
		ID: "login.from_server", Severity: critical,
		Match: func(in *Input) (Finding, bool) {
			ip, ok := in.sourceIP()
			if !ok || !in.is(core.EventLoginFailed) {
				return Finding{}, false
			}
			list, _ := in.state.failures.get(in.ServerID + "\x00" + ip.String())
			recent := 0
			for _, a := range countAttempt(list, in) {
				if in.At.Sub(a.at).Abs() <= peerFailureWindow {
					recent++
				}
			}
			if recent < failuresBeforeSuccess {
				return Finding{}, false
			}
			peerID, peerName, name, ok := in.Context.Peer(in.ServerID, ip)
			if !ok {
				return Finding{}, false
			}
			return Finding{
				About: peerID, Subject: in.ServerID, Actions: []Action{isolate(peerID)},
				Title: fmt.Sprintf("Server %s reports many failed logins from server %s", quote(name), quote(peerName)),
			}, true
		},
		Must: []Example{{Name: "fifth failure from a server", Prior: prior, Event: failed("5"), Context: peer}},
		MustNot: []Example{{Name: "one failure", Event: failed("5"), Context: peer},
			{Name: "not a server", Prior: prior, Event: failed("5")}},
	}
}
