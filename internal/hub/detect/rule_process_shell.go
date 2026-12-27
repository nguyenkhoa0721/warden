package detect

import "warden/internal/core"

func ruleShell() Rule {
	return Rule{
		ID: "process.unexpected_shell", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventProcessShell) || in.Context.Approved(in.ServerID, core.EventProcessShell, in.subject()) {
				return Finding{}, false
			}
			parent := in.attr(core.AttrParent)
			return Finding{
				Subject: parent, Title: "Web server or database opened a shell: " + quote(parent),
				Actions: append(in.processActions(), isolate(in.ServerID)),
			}, true
		},
		Must:    []Example{{Name: "nginx", Event: ev(core.EventProcessShell, "nginx", core.AttrParent, "nginx")}},
		MustNot: []Example{{Name: "other", Event: ev(core.EventProcessSuspicious, "x")}},
	}
}
