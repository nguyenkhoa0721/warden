package remediate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"warden/internal/agent/respond"
	"warden/internal/agent/safefs"
)

var alsoLine = regexp.MustCompile(`(?m)^\s*Also\s*=`)

// The same limit the job watcher hashes up to: a larger file has no hash in any
// event a person could have approved.
const maxJobFile = 1 << 20

// Where jobs live, as internal/agent/watch/jobs lists them.
var (
	cronDirs = []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
		"/var/spool/cron", "/var/spool/cron/crontabs"}
	atDirs         = []string{"/var/spool/cron/atjobs", "/var/spool/at"}
	systemUnitDirs = []string{"/etc/systemd/system", "/usr/local/lib/systemd/system"}
	userUnitDir    = "/etc/systemd/user"
	unitSuffixes   = []string{".service", ".timer", ".socket"}
)

// JobReport says what RemoveJob did.
type JobReport struct {
	Path        string `json:"path"`
	Quarantined string `json:"quarantined"` // directory on the server
	Stopped     bool   `json:"stopped"`
	Disabled    bool   `json:"disabled"`
	Note        string `json:"note,omitempty"`
}

type quarantineMeta struct {
	OriginalPath string `json:"original_path"`
	Type         string `json:"type"` // "file" or "symlink"
	Target       string `json:"target,omitempty"`
	Mode         string `json:"mode"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	SHA256       string `json:"sha256,omitempty"`
	RemovedAt    string `json:"removed_at"`
}

type job struct {
	system bool // loaded by the system manager
	// unit is set when the path is a unit file itself, not a drop-in or a link
	// that enables one.
	unit string
	// names are the units the entry belongs to.
	names []string
}

func unitSuffix(name string) bool {
	return slices.ContainsFunc(unitSuffixes, func(s string) bool { return len(name) > len(s) && strings.HasSuffix(name, s) })
}

// inUnitDir reads the part of a path below a unit directory.
func inUnitDir(rel string) (job, bool) {
	dir, name, nested := strings.Cut(rel, "/")
	switch {
	case !nested:
		return job{unit: rel, names: []string{rel}}, unitSuffix(rel)
	case strings.Contains(name, "/"):
		return job{}, false
	case strings.HasSuffix(dir, ".d"):
		return job{names: []string{strings.TrimSuffix(dir, ".d")}}, strings.HasSuffix(name, ".conf")
	case strings.HasSuffix(dir, ".wants") || strings.HasSuffix(dir, ".requires"):
		return job{names: []string{name}}, unitSuffix(name)
	}
	return job{}, false
}

// locate says which kind of job p is, or that it is none the agent removes.
func locate(p string, homes []string) (job, bool) {
	dir, name := path.Dir(p), path.Base(p)
	switch {
	case slices.Contains(cronDirs, dir):
		return job{}, name != ".placeholder" && !strings.HasPrefix(name, "tmp.")
	case slices.Contains(atDirs, dir):
		return job{}, !strings.HasPrefix(name, ".")
	}
	for _, base := range systemUnitDirs {
		if rel, ok := strings.CutPrefix(p, base+"/"); ok {
			j, ok := inUnitDir(rel)
			j.system = true
			return j, ok
		}
	}
	userDirs := []string{userUnitDir}
	for _, h := range homes {
		userDirs = append(userDirs, path.Join(h, ".config/systemd/user"))
	}
	for _, base := range userDirs {
		if rel, ok := strings.CutPrefix(p, base+"/"); ok {
			j, ok := inUnitDir(rel)
			// A user's manager: it cannot be asked over the system bus, and
			// anyone may give a unit of their own any name.
			j.unit, j.names = "", nil
			return j, ok
		}
	}
	return job{}, false
}

// protected applies the rule for freezing units to timers and sockets too.
func protected(name string) bool {
	for _, s := range unitSuffixes {
		if stem, ok := strings.CutSuffix(name, s); ok {
			return respond.ProtectedUnit(stem + ".service")
		}
	}
	return respond.ProtectedUnit(name)
}

// RemoveJob moves the job file at p into quarantine if its content still has
// the approved SHA-256. A symlink has no content and no hash, as in the job
// events: it is removed only when sum is empty.
func (r *Remediator) RemoveJob(ctx context.Context, p, sum string) (JobReport, error) {
	report := JobReport{Path: p}
	if len(p) > 4096 || !path.IsAbs(p) || path.Clean(p) != p || strings.ContainsFunc(p, unicode.IsControl) {
		return report, refuse("not a clean absolute path")
	}
	r.files.Lock()
	defer r.files.Unlock()

	users, err := r.accounts()
	if err != nil {
		return report, err
	}
	var homes []string
	for _, u := range users {
		if usableHome(u.home) {
			homes = append(homes, u.home)
		}
	}
	j, ok := locate(p, homes)
	if !ok {
		return report, refuse("not in a place the agent removes jobs from")
	}
	name := path.Base(p)
	dir, err := safefs.Open(r.opt.Root, path.Dir(p))
	if err != nil {
		return report, refuse("the directory cannot be opened without following links: %v", err)
	}
	defer dir.Close()
	info, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return report, refuse("there is no such file")
	}
	if err != nil {
		return report, err
	}
	meta := quarantineMeta{OriginalPath: p, Mode: fmt.Sprintf("%04o", info.Mode), UID: info.UID, GID: info.GID,
		RemovedAt: r.opt.Now().UTC().Format("2006-01-02T15:04:05Z")}
	var content []byte
	switch {
	case info.Regular():
		if content, info, err = dir.Read(name, maxJobFile); err != nil {
			return report, refuse("the file cannot be read safely: %v", err)
		}
		h := sha256.Sum256(content)
		meta.Type, meta.SHA256 = "file", hex.EncodeToString(h[:])
		if subtle.ConstantTimeCompare([]byte(meta.SHA256), []byte(strings.ToLower(sum))) != 1 {
			return report, refuse("the file is not the one that was approved: its content differs")
		}
	case info.Symlink():
		if sum != "" {
			return report, refuse("the path is now a symlink, not the file that was approved")
		}
		meta.Type = "symlink"
		if meta.Target, err = dir.Readlink(name); err != nil {
			return report, err
		}
		if j.system {
			j.names = append(j.names, path.Base(meta.Target))
		}
		// A link to a unit of another name is an alias or a mask: stopping or
		// disabling that name would act on somebody else's unit.
		if path.Base(meta.Target) != name {
			j.unit = ""
		}
	default:
		return report, refuse("not a file or a symlink")
	}
	if j.system && slices.ContainsFunc(j.names, protected) {
		return report, refuse("the unit is protected")
	}
	// Before anything is stopped: a removal that cannot happen must change
	// nothing.
	if err := dir.Writable(); err != nil {
		return report, hint(fmt.Errorf("change %s: %w", path.Dir(p), err))
	}

	kept, err := r.keep("quarantine")
	if err != nil {
		return report, err
	}
	removed := false
	defer func() {
		if !removed {
			_ = os.RemoveAll(kept) // the original is still in place
		}
	}()
	encoded, err := json.Marshal(meta)
	if err != nil {
		return report, err
	}
	if meta.Type == "file" {
		if err := save(kept, "content", content); err != nil {
			return report, err
		}
	}
	if err := save(kept, "meta.json", encoded); err != nil {
		return report, err
	}

	// What could not be done to the unit. The file is moved all the same: a
	// unit that refuses to stop must not be able to stay.
	var unfinished []error
	if j.system && j.unit != "" {
		// A template has no process of its own to stop.
		if stem := strings.TrimSuffix(j.unit, path.Ext(j.unit)); !strings.HasSuffix(stem, "@") {
			if err := r.opt.Systemd.Stop(ctx, j.unit); err != nil {
				unfinished = append(unfinished, fmt.Errorf("it is still running: stop %s: %w", j.unit, err))
			} else {
				report.Stopped = true
			}
		} else {
			report.Note = "instances of this template that are running were left running"
		}
		// Disabling follows Also=, which would reach units nobody approved.
		// The links left behind lead nowhere once the file is gone.
		if !alsoLine.Match(content) {
			if err := r.opt.Systemd.Disable(ctx, j.unit); err != nil {
				unfinished = append(unfinished, fmt.Errorf("disable %s: %w", j.unit, err))
			} else {
				report.Disabled = true
			}
		}
	}

	if r.opt.Own != nil {
		if err := r.opt.Own.Removes(p); err != nil {
			r.opt.Log.Warn("removal not announced", "error", err)
		}
	}
	now, err := dir.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist) && report.Disabled:
		// Disabling a linked unit removes the link itself.
	case err != nil:
		return report, err
	case !now.Same(info):
		return report, refuse("the file changed while it was being removed")
	default:
		if err := dir.Remove(name); err != nil {
			return report, hint(fmt.Errorf("remove %s: %w", p, err))
		}
	}
	removed = true
	report.Quarantined = kept
	switch {
	case j.system:
		if err := r.opt.Systemd.Reload(ctx); err != nil {
			r.opt.Log.Warn("reload systemd", "error", err)
			report.Note = "systemd was not reloaded: run systemctl daemon-reload on the server"
		}
	case strings.Contains(p, "/systemd/"):
		report.Note = "a user's systemd keeps what it already loaded until that user logs out or reloads"
	}
	r.opt.Log.Info("job quarantined", "path", p)
	if err := errors.Join(unfinished...); err != nil {
		return report, fmt.Errorf("the job file is in quarantine, but %w", err)
	}
	return report, nil
}
