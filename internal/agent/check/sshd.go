package check

import (
	"context"
	"path"
	"slices"
	"strconv"
	"strings"
)

const sshd = "/usr/sbin/sshd"

const (
	maxConfigBytes = 1 << 20
	maxConfigFiles = 64
)

func (r *Runner) sshdConfig(ctx context.Context) ([]Finding, error) {
	out, err := r.o.Command(ctx, sshd, "-T")
	settings, matches, ferr := r.readSSHD()
	var findings []Finding
	if err == nil {
		settings = parseEffective(string(out))
	} else {
		// sshd -T refuses to run without /run/sshd, which a socket activated
		// sshd only has while someone is connected. Creating it would change the
		// server, so the files are read instead.
		if ferr != nil {
			return nil, ferr
		}
		findings = append(findings, Finding{Level: LevelInfo, Title: "SSH configuration read from file",
			Detail: "sshd -T could not run, so the results rely on sshd_config and the default values."})
	}
	if matches {
		findings = append(findings, Finding{Level: LevelInfo, Title: "The SSH configuration has a Match block",
			Detail: "A Match block can change settings for some users or addresses. Review it by hand."})
	}
	return append(findings, judge(settings)...), nil
}

func parseEffective(out string) map[string]string {
	s := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			if _, seen := s[strings.ToLower(k)]; !seen {
				s[strings.ToLower(k)] = strings.ToLower(v)
			}
		}
	}
	return s
}

// readSSHD reads the global settings the way sshd does: the first value of a
// keyword wins, and Include is followed where it stands.
func (r *Runner) readSSHD() (settings map[string]string, matches bool, err error) {
	settings = map[string]string{}
	read := 0
	var load func(p string, depth int) error
	load = func(p string, depth int) error {
		if read++; read > maxConfigFiles || depth > 4 {
			return nil
		}
		b, err := r.o.FS.Read(p, maxConfigBytes)
		if err != nil {
			return err
		}
		inMatch := false
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(strings.Replace(line, "=", " ", 1))
			if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			key := strings.ToLower(fields[0])
			switch {
			case key == "match":
				inMatch = !strings.EqualFold(fields[1], "all")
				matches = matches || inMatch
			case inMatch:
			case key == "include":
				for _, pattern := range fields[1:] {
					for _, q := range r.glob(strings.Trim(pattern, `"`)) {
						_ = load(q, depth+1) // sshd skips what it cannot find
					}
				}
			default:
				if key == "challengeresponseauthentication" {
					key = "kbdinteractiveauthentication"
				}
				if _, seen := settings[key]; !seen {
					settings[key] = strings.ToLower(strings.Trim(strings.Join(fields[1:], " "), `"`))
				}
			}
		}
		return nil
	}
	err = load("/etc/ssh/sshd_config", 0)
	return settings, matches, err
}

// glob expands a pattern in the last element of an Include path.
func (r *Runner) glob(pattern string) []string {
	if !path.IsAbs(pattern) {
		pattern = path.Join("/etc/ssh", pattern)
	}
	dir, name := path.Split(pattern)
	entries, err := r.o.FS.List(path.Clean(dir), 1024)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if ok, _ := path.Match(name, e.Name()); ok {
			out = append(out, path.Join(dir, e.Name()))
		}
	}
	slices.Sort(out)
	return out
}

// judge compares settings, or OpenSSH's defaults for the absent ones.
func judge(s map[string]string) []Finding {
	get := func(key, fallback string) string {
		if v, ok := s[key]; ok {
			return v
		}
		return fallback
	}
	var out []Finding
	add := func(level, key, value, title, detail string) {
		out = append(out, Finding{Level: level, Title: title, Detail: detail,
			Untrusted: map[string]string{"setting": key, "value": value}})
	}
	password := get("passwordauthentication", "yes")
	interactive := get("kbdinteractiveauthentication", "yes")
	passwords := password == "yes" || interactive == "yes" && get("usepam", "no") == "yes"
	if password == "yes" {
		add(LevelWarning, "passwordauthentication", password, "SSH allows password logins", "Use only SSH keys to prevent password guessing.")
	} else if passwords {
		add(LevelWarning, "kbdinteractiveauthentication", interactive, "SSH still accepts passwords through PAM", "Turn off KbdInteractiveAuthentication if you want SSH keys only.")
	}
	switch root := get("permitrootlogin", "prohibit-password"); {
	case root == "yes" && passwords:
		add(LevelDanger, "permitrootlogin", root, "Root can log in with a password", "Set PermitRootLogin to prohibit-password or no.")
	case root == "yes":
		add(LevelWarning, "permitrootlogin", root, "Root can log in directly", "Set PermitRootLogin to prohibit-password or no.")
	}
	if v := get("permitemptypasswords", "no"); v == "yes" {
		add(LevelDanger, "permitemptypasswords", v, "SSH allows logins with an empty password", "Set PermitEmptyPasswords to no.")
	}
	if v := get("hostbasedauthentication", "no"); v == "yes" {
		add(LevelWarning, "hostbasedauthentication", v, "SSH trusts other machines without a user key", "Set HostbasedAuthentication to no.")
	}
	if v := get("permituserenvironment", "no"); v != "no" {
		add(LevelWarning, "permituserenvironment", v, "Users can set environment variables at login", "Set PermitUserEnvironment to no.")
	}
	if v := get("pubkeyauthentication", "yes"); v == "no" {
		add(LevelWarning, "pubkeyauthentication", v, "SSH keys are turned off", "Turn on PubkeyAuthentication.")
	}
	if v := get("maxauthtries", "6"); atoi(v) > 6 {
		add(LevelInfo, "maxauthtries", v, "Many login attempts allowed per connection", "Set MaxAuthTries to 6 or less.")
	}
	if v := get("x11forwarding", "no"); v == "yes" {
		add(LevelInfo, "x11forwarding", v, "X11 forwarding is on", "Servers usually do not need X11Forwarding.")
	}
	if v := get("loglevel", "info"); v != "verbose" && !strings.HasPrefix(v, "debug") {
		add(LevelInfo, "loglevel", v, "SSH log does not record the fingerprint of rejected keys", "LogLevel VERBOSE is needed to recognise trap SSH keys.")
	}
	return out
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
