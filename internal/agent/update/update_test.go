package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		s    State
		want bool
	}{
		{"none", State{}, false},
		{"in time", State{Status: Pending, Deadline: now.Add(time.Second), Starts: maxStarts}, false},
		{"late", State{Status: Pending, Deadline: now}, true},
		{"crash loop", State{Status: Pending, Deadline: now.Add(time.Hour), Starts: maxStarts + 1}, true},
		{"confirmed", State{Status: Confirmed, Starts: 99}, false},
		{"rolled back", State{Status: RolledBack}, false},
	}
	for _, tt := range tests {
		if got := Decide(tt.s, now); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
}

func TestCompare(t *testing.T) {
	ordered := []string{"0.9", "1.0.0~rc1", "1.0.0", "1.0.1", "1.2", "1.10", "2.0"}
	for i := 1; i < len(ordered); i++ {
		if Compare(ordered[i], ordered[i-1]) <= 0 || Compare(ordered[i-1], ordered[i]) >= 0 {
			t.Errorf("%s is not newer than %s", ordered[i], ordered[i-1])
		}
	}
	if Compare("1.0", "1.0") != 0 {
		t.Error("a version differs from itself")
	}
}

type fakeTimer struct {
	armed   []string
	fail    error
	stopped bool
}

func (f *fakeTimer) Arm(_ context.Context, _ time.Duration, program string, args ...string) error {
	f.armed = append([]string{program}, args...)
	return f.fail
}
func (f *fakeTimer) Disarm(context.Context) error { f.stopped = true; return nil }

type release struct {
	files map[string][]byte
	req   Request
	opt   Options
	timer *fakeTimer
	now   time.Time
}

func newRelease(t *testing.T) *release {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir, bin := t.TempDir(), t.TempDir()
	agent, fw := []byte("new agent"), []byte("new fw")
	manifest := fmt.Appendf(nil, "warden-release v1\nversion 1.1.0\n%x  warden-agent-linux-arm64\n%x  warden-fw-linux-arm64\n",
		sha256.Sum256(agent), sha256.Sum256(fw))
	sum := sha256.Sum256(agent)
	r := &release{timer: &fakeTimer{}, now: time.Now(), files: map[string][]byte{
		"https://hub/release/MANIFEST":                 manifest,
		"https://hub/release/warden-agent-linux-arm64": agent,
		"https://hub/release/warden-fw-linux-arm64":    fw,
	}}
	r.req = Request{CommandID: "c1", Version: "1.1.0", URL: "https://hub/release/warden-agent-linux-arm64",
		SHA256: sum[:], Signature: ed25519.Sign(priv, manifest)}
	r.opt = Options{StateDir: dir, Binary: filepath.Join(bin, "warden-agent"), FwBinary: filepath.Join(bin, "warden-fw"),
		Arch: "arm64", Current: "1.0.0", Key: pub, Timer: r.timer, Now: func() time.Time { return r.now },
		Fetch: func(_ context.Context, url string) (io.ReadCloser, error) {
			b, ok := r.files[url]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return io.NopCloser(bytes.NewReader(b)), nil
		},
		Probe: func(context.Context, string) (string, error) { return "1.1.0", nil },
	}
	for p, s := range map[string]string{r.opt.Binary: "old agent", r.opt.FwBinary: "old fw"} {
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *release) content(t *testing.T) string {
	t.Helper()
	a, err := os.ReadFile(r.opt.Binary)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.ReadFile(r.opt.FwBinary)
	if err != nil {
		t.Fatal(err)
	}
	return string(a) + ", " + string(f)
}

func TestInstallRefusals(t *testing.T) {
	tests := []struct {
		name string
		edit func(*release)
		want error
	}{
		{"no key", func(r *release) { r.opt.Key = nil }, ErrNoKey},
		{"older", func(r *release) { r.opt.Current = "2.0.0" }, ErrNotNewer},
		{"same", func(r *release) { r.opt.Current = "1.1.0" }, ErrNotNewer},
		{"signature", func(r *release) { r.req.Signature[0] ^= 1 }, ErrSignature},
		{"manifest edited", func(r *release) { r.files["https://hub/release/MANIFEST"][20] ^= 1 }, ErrSignature},
		{"wrong hash", func(r *release) { r.req.SHA256[0] ^= 1 }, ErrMismatch},
		{"tampered binary", func(r *release) { r.files["https://hub/release/warden-agent-linux-arm64"] = []byte("evil") }, ErrMismatch},
		{"tampered fw", func(r *release) { r.files["https://hub/release/warden-fw-linux-arm64"] = []byte("evil") }, ErrMismatch},
		{"other version inside", func(r *release) {
			r.opt.Probe = func(context.Context, string) (string, error) { return "9", nil }
		}, ErrMismatch},
		{"other file", func(r *release) { r.req.URL = "https://hub/release/other" }, nil},
		{"no timer", func(r *release) { r.timer.fail = errors.New("no systemd") }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRelease(t)
			tt.edit(r)
			err := New(r.opt).Install(context.Background(), r.req)
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v", err)
			}
			if got := r.content(t); got != "old agent, old fw" {
				t.Fatalf("binaries: %s", got)
			}
			if st, err := New(r.opt).State(); err != nil || st.Status != "" {
				t.Fatalf("state %+v %v", st, err)
			}
		})
	}
}

func TestInstallThenRollback(t *testing.T) {
	for _, tt := range []struct {
		name     string
		later    time.Duration
		starts   int
		rollback bool
	}{
		{"never connects", Window, 0, true},
		{"crash loop", time.Second, maxStarts + 1, true},
		{"a few restarts", time.Second, maxStarts, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRelease(t)
			u := New(r.opt)
			if err := u.Install(context.Background(), r.req); err != nil {
				t.Fatal(err)
			}
			if got := r.content(t); got != "new agent, new fw" {
				t.Fatal(got)
			}
			if len(r.timer.armed) == 0 || r.timer.armed[0] != r.opt.Binary+".prev" {
				t.Fatalf("the guard is %v", r.timer.armed)
			}
			if err := u.Install(context.Background(), r.req); !errors.Is(err, ErrPending) {
				t.Fatalf("second update: %v", err)
			}
			r.now = r.now.Add(tt.later)
			var rolled bool
			var err error
			if tt.starts == 0 {
				rolled, err = u.Guard(false)
			}
			for range tt.starts {
				rolled, err = u.Guard(true)
			}
			if err != nil || rolled != tt.rollback {
				t.Fatal(rolled, err)
			}
			want := "new agent, new fw"
			if tt.rollback {
				want = "old agent, old fw"
			}
			if got := r.content(t); got != want {
				t.Fatal(got)
			}
		})
	}
}

func TestConfirm(t *testing.T) {
	r := newRelease(t)
	if err := New(r.opt).Install(context.Background(), r.req); err != nil {
		t.Fatal(err)
	}
	// The old version connecting again proves nothing.
	if err := New(r.opt).Confirm(context.Background()); err != nil || r.timer.stopped {
		t.Fatal(err)
	}
	r.opt.Current = "1.1.0"
	u := New(r.opt)
	if err := u.Confirm(context.Background()); err != nil || !r.timer.stopped {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Hour)
	if rolled, err := u.Guard(true); rolled || err != nil {
		t.Fatal("a confirmed update was undone", err)
	}
}

func TestPublicKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "k")
	pem := "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END PUBLIC KEY-----\n"
	if err := os.WriteFile(file, []byte(pem), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := PublicKey(file); err != nil || !pub.Equal(got) {
		t.Fatal(err)
	}
	if _, err := PublicKey(file + "x"); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
}

func FuzzManifest(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.Add([]byte("warden-release v1\nversion 1\n" + string(bytes.Repeat([]byte("a"), 64)) + "  x\n"))
	f.Add([]byte("warden-release v1\nversion 1\n  ../x\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		u := New(Options{Key: pub, Fetch: func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(b)), nil
		}})
		sums, err := u.manifest(context.Background(), "", Request{Version: "1", Signature: ed25519.Sign(priv, b)})
		for name := range sums {
			if err == nil && filepath.Base(name) != name {
				t.Fatalf("name %q", name)
			}
		}
	})
}
