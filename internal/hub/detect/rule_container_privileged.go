package detect

import "warden/internal/core"

func rulePrivileged() Rule {
	return Rule{
		ID: "container.privileged", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventContainerPrivileged) || in.Context.Approved(in.ServerID, core.EventContainerPrivileged, in.subject()) {
				return Finding{}, false
			}
			return Finding{Subject: in.subject(), Title: "Container has unusually high privileges: " + quote(in.subject())}, true
		},
		Must: []Example{{Name: "privileged", Event: ev(core.EventContainerPrivileged, "x")}},
		MustNot: []Example{{Name: "coolify", Event: ev(core.EventContainerPrivileged, "coolify-proxy"),
			Context: StaticContext{ApprovedSubjects: map[string]bool{"coolify-proxy": true}}}},
	}
}
