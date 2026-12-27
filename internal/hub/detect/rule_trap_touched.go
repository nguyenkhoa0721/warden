package detect

import "warden/internal/core"

// trapLogin identifies a login with a trap credential by its source and the
// credential, which is how both reports of it can be told to be one.
func trapLogin(in *Input, credential string) string {
	return "trap login\x00" + credential + "\x00" + in.attr(core.AttrSourceIP) + "\x00" + in.attr(credential)
}

func ruleTrapTouched() Rule {
	return Rule{
		ID: "trap.touched", Severity: critical,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventTrapTouched) {
				return Finding{}, false
			}
			// The agent also reports a login with a trap key or name this way;
			// the hub's own rule sees that login too.
			var same string
			if in.attr(core.AttrMethod) == "login" {
				switch in.attr(core.AttrTrapKind) {
				case "ssh_key":
					same = trapLogin(in, core.AttrFingerprint)
				case "user":
					same = trapLogin(in, core.AttrUser)
				}
			}
			// The trap's location is kept out of titles: they reach logs and MCP.
			return Finding{
				Subject: in.attr(core.AttrTrapID), SameAs: same,
				Title: "Trap touched (" + quote(in.attr(core.AttrTrapKind)) + ") by user " + quote(in.attr(core.AttrUser)) +
					", process " + quote(in.attr(core.AttrExecutable)),
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{{Name: "file", Event: ev(core.EventTrapTouched, "", core.AttrTrapID, "t1", core.AttrTrapKind, "file")}},
		MustNot: []Example{{Name: "file change", Event: ev(core.EventFileChanged, "/root/x")}},
	}
}
