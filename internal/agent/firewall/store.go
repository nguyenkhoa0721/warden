package firewall

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
)

// Files below the state directory.
const (
	fileConfirmed = "firewall/confirmed.pb"
	filePrevious  = "firewall/previous.pb"
	filePending   = "firewall/pending.pb"
	fileDeadline  = "firewall/pending.deadline"
	fileProtected = "firewall/protected.pb"
	fileAllowlist = "firewall/allowlist.pb"
	fileIsolation = "firewall/isolation.pb"
	filePeers     = "firewall/peers.pb"
	fileBridges   = "firewall/bridges"
	fileCustom    = "firewall/custom-bridges"
	fileUplinks4  = "firewall/uplinks4"
	fileUplinks6  = "firewall/uplinks6"
	// fileConntrack says whether anything tracked connections before the
	// observing ruleset did; fileObserveOff that the ruleset was given up.
	fileConntrack  = "firewall/conntrack-before"
	fileObserveOff = "firewall/observe-off"
	fileLock       = "firewall/lock"
	fileBans       = "bans.pb"
)

// maxFileBytes bounds what is read back; the largest file is the ban list.
const maxFileBytes = 64 << 20

type store struct{ dir string }

func newStore(dir string) (store, error) {
	s := store{dir}
	if err := os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
		return s, fmt.Errorf("create state directory: %w", err)
	}
	return s, nil
}

func (s store) path(name string) string { return filepath.Join(s.dir, name) }

// lock serializes the agent and warden-fw, which change the same files and tables.
func (s store) lock(ctx context.Context) (func(), error) {
	f, err := os.OpenFile(s.path(fileLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("lock state: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("lock state: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

func (s store) read(name string) ([]byte, error) {
	f, err := os.Open(s.path(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, fmt.Errorf("%s is too large", name)
	}
	return b, nil
}

// write replaces a file so that a crash leaves the old content or the new one.
func (s store) write(name string, data []byte) error {
	path := s.path(name)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created 0600
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func (s store) rename(from, to string) error {
	if err := os.Rename(s.path(from), s.path(to)); err != nil {
		return fmt.Errorf("rename %s: %w", from, err)
	}
	return syncDir(filepath.Dir(s.path(to)))
}

func (s store) remove(names ...string) error {
	for _, name := range names {
		if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", name, err)
		}
		if err := syncDir(filepath.Dir(s.path(name))); err != nil {
			return err
		}
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// load reads a message. A missing file is reported by found being false.
func (s store) load(name string, m proto.Message) (found bool, err error) {
	b, err := s.read(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("read %s: %w", name, err)
	}
	if err := proto.Unmarshal(b, m); err != nil {
		return true, fmt.Errorf("parse %s: %w", name, err)
	}
	return true, nil
}

func (s store) save(name string, m proto.Message) error {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return s.write(name, b)
}

func (s store) spec(name string) (*wardenv1.FirewallSpec, error) {
	m := &wardenv1.FirewallSpec{}
	found, err := s.load(name, m)
	if !found || err != nil {
		return nil, err
	}
	return m, nil
}

func (s store) deadline() (time.Time, error) {
	b, err := s.read(fileDeadline)
	if err != nil {
		return time.Time{}, err
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, n), nil
}

func (s store) peers() ([]*wardenv1.BlockIsolatedPeer, error) {
	b, err := s.read(filePeers)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filePeers, err)
	}
	r := bufio.NewReader(bytes.NewReader(b))
	var out []*wardenv1.BlockIsolatedPeer
	for {
		m := &wardenv1.BlockIsolatedPeer{}
		if err := protodelim.UnmarshalFrom(r, m); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return out, fmt.Errorf("parse %s: %w", filePeers, err)
		}
		out = append(out, m)
	}
}

func (s store) savePeers(peers []*wardenv1.BlockIsolatedPeer) error {
	if len(peers) == 0 {
		return s.remove(filePeers)
	}
	var b bytes.Buffer
	for _, p := range peers {
		if _, err := protodelim.MarshalTo(&b, p); err != nil {
			return fmt.Errorf("encode %s: %w", filePeers, err)
		}
	}
	return s.write(filePeers, b.Bytes())
}

// names reads a list of interface names, dropping what cannot be one.
func (s store) names(file string) []string {
	b, err := s.read(file)
	if err != nil {
		return nil
	}
	var out []string
	for _, name := range strings.Fields(string(b)) {
		if validInterface(name) && len(out) < maxInterfaces {
			out = append(out, name)
		}
	}
	return out
}

func (s store) saveNames(file string, names []string) error {
	return s.write(file, []byte(strings.Join(names, "\n")))
}
