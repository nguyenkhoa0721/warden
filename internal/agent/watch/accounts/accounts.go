// Package accounts watches users and who belongs to the groups that grant root.
package accounts

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

var privileged = map[string]bool{"root": true, "sudo": true, "wheel": true, "docker": true, "admin": true}

const (
	userKey   = "user"
	memberKey = "member"
)

// New returns the watcher.
func New(f *watch.FS, b watch.Baseline, now func() time.Time, logger *slog.Logger) *watch.Differ {
	return &watch.Differ{
		ID: "accounts", Baseline: b, Logger: logger, Interval: 5 * time.Minute,
		Scan: func(context.Context) (map[string]string, error) { return Snapshot(f) },
		Report: func(_ context.Context, c watch.Change, emit watch.Emit) {
			// Installing a package creates accounts of its own.
			report(c, f.PackageRun(now(), 5*time.Minute), emit)
		},
		Notify: func(ctx context.Context) <-chan struct{} {
			return watch.Signals(ctx, f, []string{"/etc"}, time.Second)
		},
	}
}

// Snapshot records the accounts and the members of privileged groups.
func Snapshot(f *watch.FS) (map[string]string, error) {
	passwd, err := f.Read("/etc/passwd", 4<<20)
	if err != nil {
		return nil, err
	}
	group, err := f.Read("/etc/group", 4<<20)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	primary := map[string][]string{}
	for _, line := range strings.Split(string(passwd), "\n") {
		p := strings.Split(line, ":")
		if len(p) != 7 || p[0] == "" || len(out) >= 10000 {
			continue
		}
		out[userKey+":"+p[0]] = strings.Join([]string{p[2], p[3], p[5], p[6]}, ":")
		primary[p[3]] = append(primary[p[3]], p[0])
	}
	for _, line := range strings.Split(string(group), "\n") {
		g := strings.Split(line, ":")
		if len(g) != 4 || !privileged[g[0]] {
			continue
		}
		for _, u := range append(strings.Split(g[3], ","), primary[g[2]]...) {
			if u != "" && len(out) < 20000 {
				out[memberKey+":"+g[0]+":"+u] = ""
			}
		}
	}
	return out, nil
}

func report(c watch.Change, packageRun bool, emit watch.Emit) {
	what, name, _ := strings.Cut(c.Key, ":")
	attrs := map[string]string{core.AttrUser: name}
	if packageRun {
		attrs[core.AttrPackageRun] = "true"
	}
	if what == memberKey {
		group, user, _ := strings.Cut(name, ":")
		// There is no kind for leaving a group.
		if c.Type == watch.Added {
			attrs[core.AttrUser], attrs[core.AttrGroup] = user, group
			emit(watch.Info(core.EventGroupMemberAdded, user, attrs))
		}
		return
	}
	value, kind := c.New, core.EventUserAdded
	if c.Type == watch.Removed {
		value, kind = c.Old, core.EventUserRemoved
	}
	v := strings.SplitN(value, ":", 4)
	if len(v) != 4 || c.Type == watch.Modified && !gained(strings.SplitN(c.Old, ":", 4), v) {
		return
	}
	attrs[watch.AttrUID], attrs[watch.AttrGID], attrs["home"], attrs["shell"] = v[0], v[1], v[2], v[3]
	attrs[watch.AttrChange] = c.Type
	emit(watch.Info(kind, name, attrs))
}

// gained reports a change that gives an account something: another identity, or
// a shell where it had none. Other edits show up as a change to /etc/passwd.
func gained(old, new []string) bool {
	noShell := func(s string) bool { return strings.HasSuffix(s, "/nologin") || strings.HasSuffix(s, "/false") }
	return len(old) != 4 || old[0] != new[0] || old[1] != new[1] || noShell(old[3]) && !noShell(new[3])
}
