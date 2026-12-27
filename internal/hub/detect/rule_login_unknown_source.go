package detect

import "warden/internal/core"

func ruleUnknownSource() Rule {
	login := ev(core.EventLoginSucceeded, "", core.AttrUser, "deploy", core.AttrSourceIP, "192.0.2.1")
	local := ev(core.EventLoginSucceeded, "", core.AttrUser, "deploy", core.AttrSourceIP, "127.0.0.1")
	return Rule{
		ID: "login.unknown_source", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			ip, ok := in.sourceIP()
			if !ok || ip.IsLoopback() || !in.is(core.EventLoginSucceeded) {
				return Finding{}, false
			}
			ipKnown, asnKnown := in.Context.Source(in.ServerID, ip)
			if ipKnown && asnKnown {
				return Finding{}, false
			}
			what := "IP"
			if !asnKnown {
				what = "network provider"
			}
			return Finding{
				Subject: ip.String(),
				Title:   "Login as user " + quote(in.attr(core.AttrUser)) + " from " + what + " never seen before: " + ip.String(),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must: []Example{
			{Name: "new ip", Event: login, Context: StaticContext{UnknownIP: true}},
			{Name: "new asn", Event: login, Context: StaticContext{UnknownASN: true}},
		},
		MustNot: []Example{
			{Name: "known", Event: login},
			{Name: "loopback", Event: local, Context: StaticContext{UnknownIP: true}},
		},
	}
}
