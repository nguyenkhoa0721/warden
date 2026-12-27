package detect

import "warden/internal/core"

func ruleNewPort() Rule {
	return Rule{
		ID: "network.new_port", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventPortOpened) || in.Context.Approved(in.ServerID, core.EventPortOpened, in.subject()) {
				return Finding{}, false
			}
			port := in.attr(core.AttrPort)
			return Finding{Subject: port, Title: "New port opened outside policy: " + quote(port)}, true
		},
		Must: []Example{{Name: "port", Event: ev(core.EventPortOpened, "tcp/4444", core.AttrPort, "4444")}},
		MustNot: []Example{{Name: "approved", Event: ev(core.EventPortOpened, "tcp/80"),
			Context: StaticContext{ApprovedSubjects: map[string]bool{"tcp/80": true}}}},
	}
}
