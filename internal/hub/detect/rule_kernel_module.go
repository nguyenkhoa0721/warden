package detect

import "warden/internal/core"

func ruleKernelModule() Rule {
	return Rule{
		ID: "kernel.module", Severity: high, Maintainable: true,
		Match: func(in *Input) (Finding, bool) {
			if !in.is(core.EventKernelModule) || in.packageRun() ||
				in.Context.Approved(in.ServerID, core.EventKernelModule, in.subject()) {
				return Finding{}, false
			}
			return Finding{Subject: in.subject(), Title: "New kernel module: " + quote(in.subject())}, true
		},
		Must:    []Example{{Name: "rootkit", Event: ev(core.EventKernelModule, "diamorphine")}},
		MustNot: []Example{{Name: "package", Event: ev(core.EventKernelModule, "zfs", core.AttrPackageRun, "true")}},
	}
}
