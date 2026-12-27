package appsec

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

const (
	off   = wardenv1.AppSecMode_APP_SEC_MODE_OFF
	log   = wardenv1.AppSecMode_APP_SEC_MODE_LOG
	block = wardenv1.AppSecMode_APP_SEC_MODE_BLOCK
)

type fake struct {
	reloads  int
	broken   func(reload int) bool // is CrowdSec down after that reload
	programs []string
	rejectAt int // the reload CrowdSec's own configuration test fails
}

func (f *fake) Reload(context.Context, string) error {
	f.reloads++
	if f.reloads == f.rejectAt {
		return errors.New(`reload job ended with "failed"`)
	}
	return nil
}
func (f *fake) Active(context.Context, string) (bool, error) {
	return f.broken == nil || !f.broken(f.reloads), nil
}

func manager(t *testing.T, f *fake) (*Manager, string) {
	dir := t.TempDir()
	return New(Options{Dir: dir, Units: f, Settle: 100 * time.Millisecond,
		Run: func(_ context.Context, program string, args ...string) error {
			f.programs = append(f.programs, program+" "+strings.Join(args, " "))
			return nil
		},
		Address: func() netip.Addr { return netip.MustParseAddr("172.17.0.1") },
		Dial:    func(context.Context, string) error { return nil },
	}), dir
}

func read(t *testing.T, dir string) (string, string) {
	t.Helper()
	var out [2]string
	for i, name := range managed {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		out[i] = string(b)
	}
	return out[0], out[1]
}

func TestModes(t *testing.T) {
	f := &fake{}
	m, dir := manager(t, f)
	ctx := context.Background()
	msg, err := m.Set(ctx, log)
	if err != nil || !strings.Contains(msg, "172.17.0.1:7422") {
		t.Fatal(msg, err)
	}
	config, acquis := read(t, dir)
	if !strings.Contains(config, `SetRemediation("allow")`) || !strings.Contains(config, "CancelEvent()") || !strings.Contains(acquis, "listen_addr: 172.17.0.1:7422") {
		t.Fatal(config, acquis)
	}
	if f.reloads != 1 || !slices.ContainsFunc(f.programs, func(s string) bool { return strings.HasPrefix(s, cscli+" collections install ") }) {
		t.Fatal(f.reloads, f.programs)
	}
	if _, err := m.Set(ctx, block); err != nil {
		t.Fatal(err)
	}
	if config, _ = read(t, dir); strings.Contains(config, "on_match") {
		t.Fatal(config)
	}
	if _, err := m.Set(ctx, off); err != nil {
		t.Fatal(err)
	}
	if config, acquis = read(t, dir); config+acquis != "" {
		t.Fatal("files left")
	}
}

func TestFailureRestores(t *testing.T) {
	for name, breakIt := range map[string]func(*fake){
		"rejected":    func(f *fake) { f.rejectAt = f.reloads + 1 },
		"not healthy": func(f *fake) { at := f.reloads + 1; f.broken = func(n int) bool { return n == at } },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{}
			m, dir := manager(t, f)
			if _, err := m.Set(context.Background(), log); err != nil {
				t.Fatal(err)
			}
			before, _ := read(t, dir)
			breakIt(f)
			_, err := m.Set(context.Background(), block)
			if err == nil || !strings.Contains(err.Error(), "previous files were restored") {
				t.Fatal(err)
			}
			if after, _ := read(t, dir); after != before {
				t.Fatal(after)
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	m, dir := manager(t, &fake{})
	path := filepath.Join(dir, managed[1])
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("source: file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Set(context.Background(), block); err == nil {
		t.Fatal("overwrote a file of someone else")
	}
	if _, err := Files(block, netip.MustParseAddr("0.0.0.0")); err == nil {
		t.Error("listening everywhere")
	}
	if _, err := Files(block, netip.MustParseAddr("8.8.8.8")); err == nil {
		t.Error("listening in public")
	}
	if _, err := Files(wardenv1.AppSecMode_APP_SEC_MODE_UNSPECIFIED, netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Error("unspecified mode")
	}
}
