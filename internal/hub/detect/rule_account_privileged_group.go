package detect

import "warden/internal/core"

func rulePrivilegedGroup() Rule {
	add := func(group string) Example {
		return Example{Name: group, Event: ev(core.EventGroupMemberAdded, "bob", core.AttrUser, "bob", core.AttrGroup, group)}
	}
	return Rule{
		ID: "account.privileged_group", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			group := in.attr(core.AttrGroup)
			switch group {
			case "sudo", "docker", "wheel", "root", "admin":
			default:
				return Finding{}, false
			}
			if !in.is(core.EventGroupMemberAdded) {
				return Finding{}, false
			}
			user := in.attr(core.AttrUser)
			return Finding{
				Subject: user + ":" + group,
				Title:   "User " + quote(user) + " added to group " + group,
				Actions: []Action{isolate(in.ServerID)},
			}, true
		},
		Must:    []Example{add("sudo"), add("docker"), add("admin"), add("root")},
		MustNot: []Example{add("www-data")},
	}
}
