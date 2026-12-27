package detect

import "warden/internal/core"

func ruleUnknownKey() Rule {
	login := ev(core.EventLoginSucceeded, "", core.AttrUser, "deploy", core.AttrMethod, "publickey",
		core.AttrFingerprint, "SHA256:abc", core.AttrSourceIP, "192.0.2.1")
	return Rule{
		ID: "login.unknown_key", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			key := in.attr(core.AttrFingerprint)
			// Certificate logins are judged by their key ID, not their key.
			if !in.is(core.EventLoginSucceeded) || key == "" || in.attr(core.AttrCertKeyID) != "" ||
				in.Context.KeyKnown(in.ServerID, key) {
				return Finding{}, false
			}
			return Finding{
				Subject: key,
				Title:   "SSH key never seen logging in as user " + quote(in.attr(core.AttrUser)) + ": " + quote(key),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{{Name: "new key", Event: login, Context: StaticContext{UnknownKey: true}}},
		MustNot: []Example{{Name: "known key", Event: login}},
	}
}
