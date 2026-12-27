package detect

import (
	"strings"

	"warden/internal/core"
)

// tempOrDeleted reports an executable running from a scratch directory or from
// a file that no longer exists.
func tempOrDeleted(exe string) bool {
	return strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") ||
		strings.HasPrefix(exe, "/var/tmp/") || strings.HasSuffix(exe, " (deleted)")
}

func ruleSuspiciousProcess() Rule {
	return Rule{
		ID: "process.suspicious", Severity: high,
		Match: func(in *Input) (Finding, bool) {
			exe := in.attr(core.AttrExecutable)
			// An upgraded package leaves old processes on deleted files.
			if !in.is(core.EventProcessSuspicious) || in.packageRun() {
				return Finding{}, false
			}
			return Finding{
				Subject: exe, Title: "Suspicious process: " + quote(exe),
				Actions: in.processActions(),
			}, true
		},
		Must:    []Example{{Name: "tmp", Event: ev(core.EventProcessSuspicious, "", core.AttrExecutable, "/tmp/x")}},
		MustNot: []Example{{Name: "upgrade", Event: ev(core.EventProcessSuspicious, "", core.AttrExecutable, "/usr/bin/x (deleted)", core.AttrPackageRun, "true")}},
	}
}
