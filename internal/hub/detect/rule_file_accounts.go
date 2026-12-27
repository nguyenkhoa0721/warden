package detect

import (
	"strings"

	"warden/internal/core"
)

func isAccountFile(p string) bool {
	switch p {
	case "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers":
		return true
	}
	return strings.HasPrefix(p, "/etc/sudoers.d/") || strings.HasPrefix(p, "/etc/pam.d/")
}

// fileFinding is shared by the file rules.
func fileFinding(in *Input, what string) Finding {
	p := in.filePath()
	return Finding{Subject: p, Title: what + " changed: " + quote(p)}
}

func fileExample(p string, kv ...string) Example {
	return Example{Name: p, Event: ev(core.EventFileChanged, p, append([]string{core.AttrPath, p}, kv...)...)}
}

func ruleFileAccounts() Rule {
	return Rule{
		ID: "file.accounts", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			if !in.isFile() || in.packageRun() || !isAccountFile(in.filePath()) {
				return Finding{}, false
			}
			return fileFinding(in, "Account file"), true
		},
		Must:    []Example{fileExample("/etc/shadow"), fileExample("/etc/sudoers.d/x"), fileExample("/etc/x/../passwd")},
		MustNot: []Example{fileExample("/etc/hosts"), fileExample("/etc/passwd", core.AttrPackageRun, "true")},
	}
}
