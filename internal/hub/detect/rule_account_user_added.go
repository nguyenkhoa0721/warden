package detect

import "warden/internal/core"

func ruleUserAdded() Rule {
	return Rule{
		ID: "account.user_added", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventUserAdded) || in.packageRun() {
				return Finding{}, false
			}
			user := in.attr(core.AttrUser)
			if user == "" {
				user = in.subject()
			}
			return Finding{Subject: user, Title: "New user created: " + quote(user)}, true
		},
		Must:    []Example{{Name: "new user", Event: ev(core.EventUserAdded, "evil")}},
		MustNot: []Example{{Name: "removed", Event: ev(core.EventUserRemoved, "old")}},
	}
}
