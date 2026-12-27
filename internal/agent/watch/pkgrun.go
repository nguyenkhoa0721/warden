package watch

import (
	"strconv"
	"strings"
	"time"
)

var packageManagers = map[string]bool{
	"apt": true, "apt-get": true, "aptitude": true, "dpkg": true, "unattended-upgr": true,
	"dnf": true, "yum": true, "rpm": true,
}

// The package databases; their modification shows a run that already ended.
var packageDBs = []string{"/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite"}

// PackageRun reports whether a package manager is running or wrote its database
// within the last window. It only labels changes: anyone root can fake it, so
// the files still have to match their packages.
func (f *FS) PackageRun(now time.Time, window time.Duration) bool {
	for _, db := range packageDBs {
		if info, err := f.Lstat(db); err == nil {
			if age := now.Sub(info.ModTime()); age >= 0 && age < window {
				return true
			}
		}
	}
	pids, err := f.PIDs()
	if err != nil {
		return false
	}
	for _, pid := range pids {
		b, err := f.ReadProc("/proc/"+strconv.Itoa(pid)+"/comm", 64)
		if err == nil && packageManagers[strings.TrimSpace(string(b))] {
			return true
		}
	}
	return false
}
