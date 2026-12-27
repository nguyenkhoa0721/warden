package detect

import (
	"strings"

	"warden/internal/core"
)

func ruleForgedTerminal() Rule {
	login := func(ip, id string) *Example {
		return &Example{Name: ip + " " + id, Event: ev(core.EventLoginSucceeded, "",
			core.AttrUser, "root", core.AttrSourceIP, ip, core.AttrMethod, "publickey", core.AttrCertKeyID, id),
			Context: StaticContext{Sessions: map[string]bool{"term-1": true}}}
	}
	return Rule{
		ID: "login.forged_terminal", Severity: critical,
		// Terminal sessions arrive through the agent's tunnel, so from
		// loopback. A certificate the hub never issued means the CA key leaked.
		Match: func(in *Input) (Finding, bool) {
			ip, ok := in.sourceIP()
			id := in.attr(core.AttrCertKeyID)
			if !ok || !ip.IsLoopback() || !in.is(core.EventLoginSucceeded) ||
				(id == "" && !strings.Contains(in.attr(core.AttrMethod), "cert")) ||
				(id != "" && in.Context.IssuedSession(in.ServerID, id, in.At)) {
				return Finding{}, false
			}
			return Finding{
				Subject: id,
				Title:   "Internal login with an SSH certificate the hub did not issue: " + quote(id),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{*login("127.0.0.1", "term-9"), *login("::1", "term-9")},
		MustNot: []Example{*login("127.0.0.1", "term-1"), *login("127.0.0.1", ""), *login("192.0.2.1", "term-9")},
	}
}
