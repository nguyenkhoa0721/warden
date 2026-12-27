package detect

import "warden/internal/core"

func ruleRootPassword() Rule {
	login := func(user, method string) Example {
		return Example{Name: user + " " + method, Event: ev(core.EventLoginSucceeded, "",
			core.AttrUser, user, core.AttrMethod, method, core.AttrSourceIP, "192.0.2.1")}
	}
	return Rule{
		ID: "login.root_password", Severity: critical,
		Match: func(in *Input) (Finding, bool) {
			method := in.attr(core.AttrMethod)
			if !in.is(core.EventLoginSucceeded) || in.attr(core.AttrUser) != "root" ||
				(method != "password" && method != "keyboard-interactive") {
				return Finding{}, false
			}
			return Finding{
				Subject: in.attr(core.AttrSourceIP),
				Title:   "Root logged in with a password from " + quote(in.attr(core.AttrSourceIP)),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{login("root", "password"), login("root", "keyboard-interactive")},
		MustNot: []Example{login("root", "publickey"), login("deploy", "password")},
	}
}
