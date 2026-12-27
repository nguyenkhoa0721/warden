package detect

import "strings"

const preload = "/etc/ld.so.preload"

func isImplant(p string) bool {
	return p == preload || strings.HasPrefix(p, "/usr/local/bin/") || strings.HasPrefix(p, "/usr/local/sbin/")
}

func ruleFileImplant() Rule {
	return Rule{
		ID: "file.implant", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			p := in.filePath()
			if !in.isFile() || !isImplant(p) || in.packageRun() && p != preload {
				return Finding{}, false
			}
			f := fileFinding(in, "Location often used for malware")
			if p == preload {
				f.Severity = critical
				f.Actions = []Action{isolate(in.ServerID)}
			}
			return f, true
		},
		Must:    []Example{fileExample(preload, "package_run", "true"), fileExample("/usr/local/bin/x")},
		MustNot: []Example{fileExample("/usr/local/share/x")},
	}
}
