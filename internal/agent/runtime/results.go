package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
)

// The protocol has no acknowledgement for results. One is dropped when the
// connection that carried it stayed up afterwards, and otherwise sent again;
// the hub tells repeats apart by command ID.
const (
	maxResults     = 32
	maxResultBytes = 8 << 20
	resultLifetime = 24 * time.Hour
)

type storedResult struct {
	name string
	size int
	msg  *wardenv1.CommandResult
}

type outbox struct {
	dir string
	now func() time.Time

	mu   sync.Mutex
	list []storedResult
	n    int
}

func openOutbox(stateDir string, now func() time.Time) (*outbox, error) {
	o := &outbox{dir: filepath.Join(stateDir, "results"), now: now}
	if err := privateDir(o.dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(o.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries { // sorted by name, which starts with the time
		p := filepath.Join(o.dir, e.Name())
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || now().Sub(info.ModTime()) > resultLifetime || e.Name()[0] == '.' {
			_ = os.Remove(p)
			continue
		}
		b, err := readFile(p, maxResultBytes)
		msg := &wardenv1.CommandResult{}
		if err != nil || proto.Unmarshal(b, msg) != nil {
			_ = os.Remove(p)
			continue
		}
		o.list = append(o.list, storedResult{name: e.Name(), size: len(b), msg: msg})
	}
	return o, nil
}

func (o *outbox) add(msg *wardenv1.CommandResult) error {
	b, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.n++
	name := fmt.Sprintf("%020d-%06d", o.now().UnixNano(), o.n)
	o.list = append(o.list, storedResult{name: name, size: len(b), msg: msg})
	total := 0
	for _, r := range o.list {
		total += r.size
	}
	for len(o.list) > 1 && (len(o.list) > maxResults || total > maxResultBytes) {
		total -= o.list[0].size
		_ = os.Remove(filepath.Join(o.dir, o.list[0].name))
		o.list = o.list[1:]
	}
	// Queued in memory even when the disk refuses, so it still gets sent.
	return writeFile(filepath.Join(o.dir, name), b, 0o600)
}

func (o *outbox) pending() []storedResult {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.list)
}

func (o *outbox) delivered(name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.list = slices.DeleteFunc(o.list, func(r storedResult) bool { return r.name == name })
	_ = os.Remove(filepath.Join(o.dir, name))
}
