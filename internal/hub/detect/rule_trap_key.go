package detect

import "warden/internal/core"

func ruleTrapKey() Rule {
	login := ev(core.EventLoginFailed, "", core.AttrFingerprint, "SHA256:trap", core.AttrSourceIP, "192.0.2.1")
	return Rule{
		ID: "trap.ssh_key", Severity: critical,
		// The planted key opens nothing, so any sighting means someone took it.
		Match: func(in *Input) (Finding, bool) {
			key := in.attr(core.AttrFingerprint)
			if !in.is(core.EventLoginFailed, core.EventLoginSucceeded) || key == "" || !in.Context.TrapKey(key) {
				return Finding{}, false
			}
			return Finding{
				Subject: key, SameAs: trapLogin(in, core.AttrFingerprint), Title: "Trap SSH key used from " + quote(in.attr(core.AttrSourceIP)),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{{Name: "trap key", Event: login, Context: StaticContext{TrapKeys: map[string]bool{"SHA256:trap": true}}}},
		MustNot: []Example{{Name: "other key", Event: login}},
	}
}
