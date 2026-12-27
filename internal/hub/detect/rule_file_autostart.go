package detect

import "strings"

var autostartPrefixes = []string{
	"/etc/systemd/", "/lib/systemd/system/", "/usr/lib/systemd/", "/usr/local/lib/systemd/",
	"/etc/cron", "/var/spool/cron", "/etc/profile.d/",
}

func isAutostart(p string) bool {
	for _, prefix := range autostartPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return p == "/etc/rc.local" || strings.Contains(p, "/.config/systemd/")
}

func ruleFileAutostart() Rule {
	return Rule{
		ID: "file.autostart", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			p := in.filePath()
			// Packages install units, but never write a user's crontab.
			if !in.isFile() || !isAutostart(p) || in.packageRun() && !strings.HasPrefix(p, "/var/spool/cron") {
				return Finding{}, false
			}
			return fileFinding(in, "Autostart file"), true
		},
		Must:    []Example{fileExample("/etc/cron.d/x"), fileExample("/etc/systemd/system/a.service"), fileExample("/etc/rc.local")},
		MustNot: []Example{fileExample("/etc/nginx/nginx.conf"), fileExample("/etc/cron.d/x", "package_run", "true")},
	}
}
