package detect

import "warden/internal/core"

func ruleTrapUser() Rule {
	login := ev(core.EventLoginFailed, "", core.AttrUser, "backupadm", core.AttrSourceIP, "192.0.2.1")
	return Rule{
		ID: "trap.user", Severity: critical,
		Match: func(in *Input) (Finding, bool) {
			user := in.attr(core.AttrUser)
			if !in.is(core.EventLoginFailed, core.EventLoginSucceeded) || user == "" || !in.Context.TrapUser(in.ServerID, user) {
				return Finding{}, false
			}
			return Finding{
				Subject: user, SameAs: trapLogin(in, core.AttrUser),
				Title:   "Someone tried to log in to trap account " + quote(user) + " from " + quote(in.attr(core.AttrSourceIP)),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{{Name: "trap user", Event: login, Context: StaticContext{TrapUsers: map[string]bool{"backupadm": true}}}},
		MustNot: []Example{{Name: "normal user", Event: login}},
	}
}
