package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

const (
	maxOwnFiles    = 128
	maxOwnVersions = 4
)

type ownState struct {
	SHA256 string `json:"sha256,omitempty"` // empty: removed
	Mode   uint32 `json:"mode,omitempty"`
	Until  int64  `json:"until,omitempty"` // set for a transient unit: Unix seconds
}

// OwnWrites remembers what the agent itself put into watched places, so that
// the file watcher reports only what somebody else did. A change is ignored
// only when path, content and mode are all what the agent wrote. It is read
// from disk each time because the update guard is another process.
type OwnWrites struct {
	path string
	mu   sync.Mutex
	root string // "/", or a test's tree
	now  func() time.Time
}

const (
	transientDir = "/run/systemd/transient"
	maxUnitBytes = 64 << 10
	// unitSlack covers the job watcher's slowest scan after a unit is due.
	unitSlack = 10 * time.Minute
)

// NewOwnWrites keeps its record in stateDir.
func NewOwnWrites(stateDir string) *OwnWrites {
	return &OwnWrites{path: filepath.Join(stateDir, "own-writes.json"), root: "/", now: time.Now}
}

// Wrote records content about to be written to path. Call it before writing.
func (o *OwnWrites) Wrote(path string, content []byte, mode uint32) error {
	sum := sha256.Sum256(content)
	return o.WroteHash(path, hex.EncodeToString(sum[:]), mode)
}

// WroteHash is Wrote for content known by its SHA-256 in hex.
func (o *OwnWrites) WroteHash(path, sum string, mode uint32) error {
	return o.add(path, ownState{SHA256: sum, Mode: mode})
}

// CreatedUnit records the timer and service systemd has just written for a
// transient unit the agent asked for. Their content is read back now, so that
// only those exact files at those exact paths pass the job watcher, and only
// for ttl. Call it right after systemd has confirmed the unit.
func (o *OwnWrites) CreatedUnit(unit string, ttl time.Duration) error {
	var errs []error
	for _, suffix := range []string{".timer", ".service"} {
		path := transientDir + "/" + unit + suffix
		content, err := readFile(filepath.Join(o.root, path), maxUnitBytes)
		if err != nil {
			errs = append(errs, fmt.Errorf("read the unit back: %w", err))
			continue
		}
		sum := sha256.Sum256(content)
		errs = append(errs, o.add(path, ownState{SHA256: hex.EncodeToString(sum[:]), Until: o.now().Add(ttl).Unix()}))
	}
	return errors.Join(errs...)
}

// Removes records that path is about to be removed.
func (o *OwnWrites) Removes(path string) error { return o.add(path, ownState{}) }

func (o *OwnWrites) add(path string, s ownState) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	m := map[string][]ownState{}
	if err := loadJSON(o.path, &m); err != nil {
		m = map[string][]ownState{}
	}
	// Every apply adds two units: what has expired makes room first, so that
	// they do not push out the record of the agent's files.
	now := o.now().Unix()
	for p, list := range m {
		list = slices.DeleteFunc(list, func(x ownState) bool { return x.Until != 0 && x.Until < now })
		if len(list) == 0 {
			delete(m, p)
			continue
		}
		m[p] = list
	}
	if len(m) >= maxOwnFiles && m[path] == nil {
		clear(m)
	}
	list := append(slices.DeleteFunc(m[path], func(x ownState) bool { return x == s }), s)
	if len(list) > maxOwnVersions {
		list = list[len(list)-maxOwnVersions:]
	}
	m[path] = list
	return saveJSON(o.path, m)
}

func (o *OwnWrites) mine(ev *wardenv1.Event) bool {
	kind := ev.GetKind()
	job := kind == core.EventJobAdded || kind == core.EventJobChanged || kind == core.EventJobRemoved
	if !job && !strings.HasPrefix(kind, "file.") {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	m := map[string][]ownState{}
	if err := loadJSON(o.path, &m); err != nil {
		return false
	}
	for _, s := range m[ev.GetAttributes()[core.AttrPath]] {
		if job != (s.Until != 0) {
			continue
		}
		if job {
			if o.ownJob(ev, s) {
				return true
			}
			continue
		}
		if ev.GetKind() == core.EventFileDeleted {
			if s.SHA256 == "" {
				return true
			}
			continue
		}
		mode, err := strconv.ParseUint(ev.GetAttributes()[watch.AttrMode], 8, 32)
		if err == nil && s.SHA256 != "" && s.SHA256 == ev.GetAttributes()[core.AttrSHA256] && uint32(mode)&0o7777 == s.Mode {
			return true
		}
	}
	return false
}

// ownJob reports that a job event is about exactly the unit file in s.
func (o *OwnWrites) ownJob(ev *wardenv1.Event, s ownState) bool {
	attrs := ev.GetAttributes()
	if o.now().Unix() > s.Until || s.SHA256 == "" || attrs["link_target"] != "" {
		return false
	}
	if ev.GetKind() == core.EventJobRemoved {
		return attrs[core.AttrOldSHA256] == s.SHA256
	}
	return attrs[core.AttrSHA256] == s.SHA256
}

// filter passes on every event that is not the agent's own doing.
func (o *OwnWrites) filter(next watch.Emit) watch.Emit {
	return func(ev *wardenv1.Event) {
		if !o.mine(ev) {
			next(ev)
		}
	}
}
