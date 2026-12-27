package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
	"warden/internal/agent/respond"
)

var baselineName = regexp.MustCompile(`^[a-z_]{1,32}$`)

// diskBaseline keeps the watchers' snapshots on this server. Nothing here is
// sent to the hub, which matters for the trap locations.
type diskBaseline struct {
	dir string
	now func() time.Time
	mu  sync.Mutex
}

func newDiskBaseline(stateDir string) (*diskBaseline, error) {
	b := &diskBaseline{dir: filepath.Join(stateDir, "baseline"), now: time.Now}
	return b, privateDir(b.dir)
}

// Load implements watch.Baseline.
func (b *diskBaseline) Load(_ context.Context, name string) (map[string]string, bool, error) {
	if !baselineName.MatchString(name) {
		return nil, false, errors.New("bad baseline name")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	path := filepath.Join(b.dir, name+".json")
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	m := map[string]string{}
	if err := loadJSON(path, &m); err != nil {
		return nil, false, fmt.Errorf("load baseline %s: %w", name, err)
	}
	return m, true, nil
}

// Save implements watch.Baseline.
func (b *diskBaseline) Save(_ context.Context, name string, entries map[string]string) error {
	if !baselineName.MatchString(name) {
		return errors.New("bad baseline name")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if name == liveName {
		if err := b.keepReference(entries); err != nil {
			return fmt.Errorf("keep the files reference: %w", err)
		}
	}
	if err := saveJSON(filepath.Join(b.dir, name+".json"), entries); err != nil {
		return fmt.Errorf("save baseline %s: %w", name, err)
	}
	return nil
}

// freezeHistory implements respond.History.
type freezeHistory struct{ path string }

func (h freezeHistory) Load() (respond.FreezeState, error) {
	var s respond.FreezeState
	var raw json.RawMessage
	if err := loadJSON(h.path, &raw); err != nil || raw == nil {
		return s, err
	}
	// Earlier versions kept only the times of recent freezes, as a list. They
	// still count towards the hourly limit; refusing to read them would refuse
	// every freeze.
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		err := json.Unmarshal(raw, &s.Recent)
		return s, err
	}
	err := json.Unmarshal(raw, &s)
	return s, err
}

func (h freezeHistory) Save(s respond.FreezeState) error { return saveJSON(h.path, s) }
