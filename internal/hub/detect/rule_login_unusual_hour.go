package detect

import "warden/internal/core"

func ruleUnusualHour() Rule {
	login := ev(core.EventLoginSucceeded, "", core.AttrUser, "deploy")
	return Rule{
		ID: "login.unusual_hour", Severity: low,
		Match: func(in *Input) (Finding, bool) {
			user := in.attr(core.AttrUser)
			if !in.is(core.EventLoginSucceeded) || in.Context.UsualHour(in.ServerID, user, in.At) {
				return Finding{}, false
			}
			return Finding{Subject: user, ScoreOnly: true, Title: "Login at an unusual hour: user " + quote(user)}, true
		},
		Must:    []Example{{Name: "night", Event: login, Context: StaticContext{UnusualHour: true}}},
		MustNot: []Example{{Name: "usual", Event: login}},
	}
}
