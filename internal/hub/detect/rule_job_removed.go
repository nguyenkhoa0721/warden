package detect

import "warden/internal/core"

func ruleJobRemoved() Rule {
	return Rule{
		ID: "job.removed", Severity: low,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventJobRemoved) {
				return Finding{}, false
			}
			return Finding{Subject: in.subject(), Title: "Scheduled job removed: " + quote(in.subject())}, true
		},
		Must:    []Example{{Name: "removed", Event: ev(core.EventJobRemoved, "cron:x")}},
		MustNot: []Example{{Name: "added", Event: ev(core.EventJobAdded, "cron:x")}},
	}
}
