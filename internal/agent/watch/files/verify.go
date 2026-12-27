package files

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

// ParseVerify reads the output of "dpkg --verify" or "rpm -Va" and returns the
// packaged files whose contents differ, and the programs and libraries that are
// missing. Configuration files are expected to differ.
func ParseVerify(out string) map[string]string {
	found := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, " /")
		if i < 0 || len(found) >= 10000 {
			continue
		}
		head := strings.Fields(line[:i])
		if len(head) == 0 || len(head) > 2 || len(head) == 2 && head[1] == "c" {
			continue
		}
		p := line[i+1:]
		switch {
		case head[0] == "missing":
			for _, dir := range []string{"/bin/", "/sbin/", "/lib", "/usr/bin/", "/usr/sbin/", "/usr/lib"} {
				if strings.HasPrefix(p, dir) {
					found[p] = "missing"
					break
				}
			}
		case len(head[0]) == 9 && head[0][2] == '5':
			found[p] = "modified"
		}
	}
	return found
}

// verifyPackages runs the package manager's own check.
func verifyPackages(ctx context.Context) (map[string]string, error) {
	program, args := "/usr/bin/dpkg", []string{"--verify"}
	if _, err := os.Stat(program); err != nil {
		program, args = "/usr/bin/rpm", []string{"-Va", "--noghost"}
	}
	out, err := watch.Output(ctx, 30*time.Minute, 4<<20, program, args...)
	var exit *exec.ExitError
	// rpm exits non-zero when it finds differences.
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() > 0) {
		return nil, err
	}
	return ParseVerify(string(out)), nil
}

const verifyBaseline = "packages"

// Verify checks installed files against their packages and reports differences
// not reported before.
func (w *Watcher) Verify(ctx context.Context, emit watch.Emit) error {
	run := w.VerifyPackages
	if run == nil {
		run = verifyPackages
	}
	old, _, err := w.Baseline.Load(ctx, verifyBaseline)
	if err != nil {
		return err
	}
	now, err := run(ctx)
	if err != nil {
		return err
	}
	for _, c := range watch.Diff(old, now) {
		if c.Type == watch.Removed {
			continue
		}
		kind := core.EventFileChanged
		if c.New == "missing" {
			kind = core.EventFileDeleted
		}
		attrs := map[string]string{core.AttrPath: c.Key, core.AttrIndicator: "package_verify"}
		if s, err := w.FS.State(ctx, c.Key); err == nil {
			attrs[core.AttrSHA256] = s.SHA256
		}
		if w.FS.PackageRun(w.Now(), packageWindow) {
			attrs[core.AttrPackageRun] = "true"
		}
		emit(watch.High(kind, c.Key, attrs))
	}
	return w.Baseline.Save(ctx, verifyBaseline, now)
}
