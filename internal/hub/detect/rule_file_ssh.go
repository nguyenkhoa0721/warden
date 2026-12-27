package detect

import (
	"strings"

	"warden/internal/core"
)

func isAuthorizedKeys(p string) bool {
	return strings.HasSuffix(p, "/.ssh/authorized_keys") || strings.HasSuffix(p, "/.ssh/authorized_keys2")
}

func ruleFileSSH() Rule {
	return Rule{
		ID: "file.ssh", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			p := in.filePath()
			// A package run never explains a change to a user's keys.
			if !in.isFile() || !(isAuthorizedKeys(p) || isSSHConfig(p) && !in.packageRun()) {
				return Finding{}, false
			}
			f := fileFinding(in, "SSH configuration")
			f.Actions = []Action{isolate(in.ServerID)}
			return f, true
		},
		Must: []Example{
			fileExample("/root/.ssh/authorized_keys"),
			fileExample("/home/a/.ssh/authorized_keys", core.AttrPackageRun, "true"),
			fileExample("/etc/ssh/sshd_config"),
		},
		MustNot: []Example{fileExample("/root/.ssh/known_hosts")},
	}
}

func isSSHConfig(p string) bool { return strings.HasPrefix(p, "/etc/ssh/") }
