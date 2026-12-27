package check

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	aptGet    = "/usr/bin/apt-get"
	dnf       = "/usr/bin/dnf"
	aptLists  = "/var/lib/apt/lists"
	staleList = 7 * 24 * time.Hour
)

// Simulates, takes no lock, writes no cache and uses only the lists on disk.
var aptArgs = []string{"--simulate", "--no-download", "-o", "Debug::NoLocking=true",
	"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade"}

var (
	aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[(\S+)\] )?\((\S+) ([^)]*)\)`)
	dnfLine = regexp.MustCompile(`^\S+\s+(\S+?)/Sec\.\s+(\S+)$`)
)

func update(pkg, old, new string) Finding {
	return Finding{Level: LevelWarning, Title: "Security updates are not installed", Detail: "Install the updates at the next maintenance window.",
		Untrusted: map[string]string{"package": pkg, "installed": old, "available": new}}
}

func (r *Runner) pendingUpdates(ctx context.Context) ([]Finding, error) {
	if _, err := r.o.FS.Stat(aptGet); err == nil {
		return r.aptUpdates(ctx)
	}
	if _, err := r.o.FS.Stat(dnf); err != nil {
		return nil, errors.New("no supported package manager")
	}
	out, err := r.o.Command(ctx, dnf, "--cacheonly", "--quiet", "updateinfo", "list", "--security")
	if err != nil {
		return nil, fmt.Errorf("list security updates: %w", err)
	}
	var findings []Finding
	for _, line := range strings.Split(string(out), "\n") {
		if m := dnfLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			findings = append(findings, update(m[2], "", ""))
		}
	}
	return findings, nil
}

func (r *Runner) aptUpdates(ctx context.Context) ([]Finding, error) {
	out, err := r.o.Command(ctx, aptGet, aptArgs...)
	if err != nil {
		return nil, fmt.Errorf("simulate upgrade: %w", err)
	}
	var findings []Finding
	for _, line := range strings.Split(string(out), "\n") {
		m := aptInst.FindStringSubmatch(line)
		// The origin reads "Ubuntu:24.04/noble-security" or "Debian-Security:...".
		if m != nil && (strings.Contains(m[4], "-security") || strings.Contains(m[4], "Debian-Security")) {
			findings = append(findings, update(m[1], m[2], m[3]))
		}
	}
	// Old lists would make "nothing pending" meaningless.
	var newest time.Time
	entries, _ := r.o.FS.List(aptLists, 4096)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && info.Name() != "lock" && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() || r.o.Now().Sub(newest) > staleList {
		findings = append(findings, Finding{Level: LevelWarning, Title: "Package list is stale",
			Detail: "The package list has not been refreshed in 7 days, so it may miss updates."})
	}
	return findings, nil
}
