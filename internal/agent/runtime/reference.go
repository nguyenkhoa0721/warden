package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"warden/internal/agent/check"
)

// The files watcher saves every change as it reports it, so comparing with its
// snapshot would always find nothing. file_integrity therefore compares with a
// copy that stays put.
const (
	liveName      = "files"
	referenceFile = "files_reference.json"
	referenceAge  = 7 * 24 * time.Hour
)

type reference struct {
	Taken   time.Time         `json:"taken"`
	Entries map[string]string `json:"entries"`
}

// keepReference is called before the files snapshot on disk becomes entries.
// The first complete snapshot is the first reference. One older than
// referenceAge is replaced by the snapshot as it was before this change, so
// that the change which arrives on that day is not swallowed. b.mu is held.
func (b *diskBaseline) keepReference(entries map[string]string) error {
	old, err := b.readReference()
	if err == nil && old != nil && b.now().Sub(old.Taken) < referenceAge {
		return nil
	}
	before := map[string]string{}
	path := filepath.Join(b.dir, liveName+".json")
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		before = entries
	} else if err := loadJSON(path, &before); err != nil {
		return err
	}
	return saveJSON(filepath.Join(b.dir, referenceFile), reference{Taken: b.now().UTC(), Entries: before})
}

// readReference returns nil without an error when there is none yet.
func (b *diskBaseline) readReference() (*reference, error) {
	path := filepath.Join(b.dir, referenceFile)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	r := &reference{}
	if err := loadJSON(path, r); err != nil {
		return nil, err
	}
	return r, nil
}

// referenceView is the baseline the checks read: the reference in place of the
// watcher's snapshot. It cannot be written.
type referenceView struct{ b *diskBaseline }

func (v referenceView) Load(ctx context.Context, name string) (map[string]string, bool, error) {
	if name != liveName {
		return v.b.Load(ctx, name)
	}
	v.b.mu.Lock()
	defer v.b.mu.Unlock()
	r, err := v.b.readReference()
	if r == nil {
		return nil, false, err
	}
	return r.Entries, true, nil
}

func (v referenceView) Save(context.Context, string, map[string]string) error {
	return errors.New("the reference is read only")
}

// datedChecks says in a file_integrity result what it was compared with.
type datedChecks struct {
	Checks
	b *diskBaseline
}

func (d datedChecks) Run(ctx context.Context, name string) ([]byte, error) {
	out, err := d.Checks.Run(ctx, name)
	if err != nil || name != check.FileIntegrity {
		return out, err
	}
	d.b.mu.Lock()
	r, rerr := d.b.readReference()
	d.b.mu.Unlock()
	if rerr != nil || r == nil {
		return out, nil // the result already warns about it
	}
	var res check.Result
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, err
	}
	since := check.Finding{Level: check.LevelInfo, Title: "Compared with the baseline from " + r.Taken.Format(time.DateOnly),
		Detail: "Changes made before this date are no longer shown here."}
	res.Findings = append([]check.Finding{since}, res.Findings...)
	for {
		b, err := json.Marshal(res)
		if err != nil || len(b) <= check.MaxOutput || len(res.Findings) <= 1 {
			return b, err
		}
		res.Findings = res.Findings[:len(res.Findings)-1]
	}
}
