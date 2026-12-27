// Package files watches the files that decide who can get into a server and
// what runs on it. It records hashes, never contents.
package files

import "strings"

// Target is a path to watch. A directory is watched with everything below it.
type Target struct {
	Path string
	Dir  bool
}

// Defaults are the paths of SPEC.md section 7.2, apart from the authorized_keys
// files, which follow the home directories in /etc/passwd.
func Defaults() []Target {
	var t []Target
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/crontab", "/etc/anacrontab", "/etc/rc.local", "/etc/ld.so.preload", "/etc/profile"} {
		t = append(t, Target{Path: p})
	}
	for _, p := range []string{"/etc/sudoers.d", "/etc/pam.d", "/etc/ssh", "/etc/systemd", "/usr/lib/systemd/system",
		"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
		"/var/spool/cron", "/etc/profile.d", "/usr/local/bin", "/usr/local/sbin"} {
		t = append(t, Target{Path: p, Dir: true})
	}
	return t
}

// homes returns the home directories of accounts that can have SSH keys.
func homes(passwd []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(passwd), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 || len(out) >= 1024 {
			continue
		}
		home := f[5]
		if strings.HasPrefix(home, "/") && home != "/" && home != "/nonexistent" && !seen[home] {
			seen[home] = true
			out = append(out, home)
		}
	}
	return out
}
