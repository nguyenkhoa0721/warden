package detect

import "warden/internal/core"

func ruleAuthorizedKey() Rule {
	return Rule{
		ID: "account.authorized_key", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventAuthorizedKeyAdded) {
				return Finding{}, false
			}
			user, key := in.attr(core.AttrUser), in.attr(core.AttrFingerprint)
			actions := []Action{isolate(in.ServerID)}
			if ValidSSHKey(user, key) {
				actions = append([]Action{{"ssh_key.remove", "Remove SSH key", map[string]any{
					"server_id": in.ServerID, "user": user, "fingerprint": key,
				}}}, actions...)
			}
			return Finding{
				Subject: user + ":" + key,
				Title:   "New SSH key added for user " + quote(user),
				Actions: actions,
			}, true
		},
		Must:    []Example{{Name: "key added", Event: ev(core.EventAuthorizedKeyAdded, "root", core.AttrUser, "root")}},
		MustNot: []Example{{Name: "user added", Event: ev(core.EventUserAdded, "x")}},
	}
}
