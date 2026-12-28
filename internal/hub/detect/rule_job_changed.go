package detect

import "warden/internal/core"

func ruleJobChanged() Rule {
	return Rule{
		ID: "job.changed", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventJobAdded, core.EventJobChanged) || in.packageRun() ||
				in.Context.Approved(in.ServerID, in.Event.GetKind(), in.subject()) {
				return Finding{}, false
			}
			var actions []Action
			if file, hash := in.attr(core.AttrPath), in.attr(core.AttrSHA256); ValidJob(file, hash) {
				actions = []Action{{"job.remove", "Remove scheduled job", map[string]any{
					"server_id": in.ServerID, "path": file, "sha256": hash,
				}}}
			}
			return Finding{Subject: in.subject(), Title: "Scheduled job added or changed: " + quote(in.subject()),
				Actions: actions}, true
		},
		Must: []Example{{Name: "cron", Event: ev(core.EventJobAdded, "cron:x")}},
		MustNot: []Example{{Name: "approved", Event: ev(core.EventJobAdded, "cron:x"),
			Context: StaticContext{ApprovedSubjects: map[string]bool{"cron:x": true}}}},
	}
}
