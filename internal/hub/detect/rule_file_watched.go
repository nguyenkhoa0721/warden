package detect

func ruleFileWatched() Rule {
	return Rule{
		ID: "file.watched", Severity: low,
		// The rest: directories the owner asked to watch.
		Match: func(in *Input) (Finding, bool) {
			p := in.filePath()
			if !in.isFile() || in.packageRun() || isAccountFile(p) || isAutostart(p) || isImplant(p) ||
				isSystemBinary(p) || isAuthorizedKeys(p) || isSSHConfig(p) {
				return Finding{}, false
			}
			return fileFinding(in, "Watched file"), true
		},
		Must:    []Example{fileExample("/srv/app/config.yml")},
		MustNot: []Example{fileExample("/etc/passwd"), fileExample("/etc/ssh/sshd_config")},
	}
}
