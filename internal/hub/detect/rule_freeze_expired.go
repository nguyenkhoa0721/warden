package detect

import "fmt"

// attrAction says what a change.note of an agent is about.
const attrAction = "action"

// ruleFreezeExpired keeps a person looking: an automatic freeze that ran out
// lets the suspicious workload run again.
func ruleFreezeExpired() Rule {
	expired := ev("change.note", "0123456789ab", attrAction, "freeze_expired")
	return Rule{
		ID: "freeze.expired", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			if !in.is("change.note") || in.attr(attrAction) != "freeze_expired" {
				return Finding{}, false
			}
			return Finding{Subject: in.subject(),
				Title: fmt.Sprintf("Auto-freeze expired, %s is running again", quote(in.subject()))}, true
		},
		Must:    []Example{{Name: "expired", Event: expired}},
		MustNot: []Example{{Name: "another note", Event: ev("change.note", "deploy", attrAction, "deploy")}},
	}
}
