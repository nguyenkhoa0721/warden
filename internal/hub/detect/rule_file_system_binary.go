package detect

import "strings"

func isSystemBinary(p string) bool {
	for _, prefix := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/lib/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func ruleFileSystemBinary() Rule {
	return Rule{
		ID: "file.system_binary", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			p := in.filePath()
			if !in.isFile() || in.packageRun() || !isSystemBinary(p) || isAutostart(p) {
				return Finding{}, false
			}
			return fileFinding(in, "System program (not installed by the package manager)"), true
		},
		Must:    []Example{fileExample("/usr/bin/ssh"), fileExample("/usr/sbin/sshd")},
		MustNot: []Example{fileExample("/usr/bin/ssh", "package_run", "true"), fileExample("/opt/app/bin")},
	}
}
