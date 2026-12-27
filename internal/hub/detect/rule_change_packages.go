package detect

import "warden/internal/core"

func rulePackages() Rule {
	return Rule{
		ID: "change.packages", Severity: low,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventPackagesUpdated) && !(in.packageRun() && (in.isFile() || in.is(core.EventUserAdded))) {
				return Finding{}, false
			}
			return Finding{Subject: "packages", Package: true, Title: "System update"}, true
		},
		Must:    []Example{{Name: "apt", Event: ev(core.EventPackagesUpdated, "")}, fileExample("/usr/bin/ls", core.AttrPackageRun, "true")},
		MustNot: []Example{fileExample("/usr/bin/ls")},
	}
}
