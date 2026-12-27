package ha_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"warden/internal/hub/adapter/probe"
	"warden/internal/hub/ha"
	"warden/internal/hub/store"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func TestConfig(t *testing.T) {
	good := ha.ReplicaConfig{DBPath: "/d/core.db", Type: "s3", Bucket: "b", Path: "hub-a", MetricsAddr: "127.0.0.1:9090"}
	path := filepath.Join(t.TempDir(), "ls.yml")
	if err := ha.WriteConfig(path, good); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	for _, want := range []string{`path: "/d/core.db"`, "sync-interval: 1s", "retention: 336h"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %q", want)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	for name, change := range map[string]func(*ha.ReplicaConfig){
		"newline":   func(c *ha.ReplicaConfig) { c.Bucket = "b\naddr: 0.0.0.0:1" },
		"expansion": func(c *ha.ReplicaConfig) { c.Path = "${HOME}" },
		"public":    func(c *ha.ReplicaConfig) { c.MetricsAddr = ":9090" },
		"relative":  func(c *ha.ReplicaConfig) { c.DBPath = "-x" },
		"type":      func(c *ha.ReplicaConfig) { c.Type = "nats" },
	} {
		c := good
		change(&c)
		if _, err := c.YAML(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLitestreamCommands(t *testing.T) {
	var calls [][]string
	l := &ha.Litestream{Binary: "/usr/bin/litestream", ConfigPath: "/etc/ls.yml", DBPath: "/d/core.db",
		Runner: func(_ context.Context, _ string, args, _ []string) ([]byte, error) {
			calls = append(calls, args)
			if args[0] == "ltx" && args[4] == "all" {
				return []byte(`[{"level":1,"timestamp":"2026-01-02T03:04:05Z"},{"timestamp":"2026-01-01T00:00:00Z"}]`), nil
			}
			return []byte(`[]`), nil
		}}
	at, err := l.Newest(context.Background())
	if err != nil || at.Day() != 2 {
		t.Fatal(at, err)
	}
	if err := l.Restore(context.Background(), "/tmp/out.db"); err != nil {
		t.Fatal(err)
	}
	if last := calls[len(calls)-1]; !slices.Equal(last[len(last)-2:], []string{"--", "/d/core.db"}) {
		t.Errorf("args %v", last)
	}
	if l.Restore(context.Background(), "-o") == nil {
		t.Error("relative output accepted")
	}
}

func TestProgramErrorsHideCredentials(t *testing.T) {
	bin := "/bin/ls" // fails on the unknown operands and echoes them
	l := &ha.Litestream{Binary: bin, ConfigPath: "/nonexistent-SECRETKEY", DBPath: "/nonexistent",
		Env: ha.Environment("id", "SECRETKEY")}
	_, err := l.Newest(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRETKEY") {
		t.Errorf("err = %v", err)
	}
}

// replica copies a real backup of a store, or damages it.
type replica struct {
	good   string
	at     time.Time
	damage bool
	down   bool
}

func (r *replica) Newest(context.Context) (time.Time, error) {
	if r.down {
		return time.Time{}, errors.New("unreachable")
	}
	return r.at, nil
}

func (r *replica) Restore(_ context.Context, out string) error {
	b, err := os.ReadFile(r.good)
	if err != nil {
		return err
	}
	if r.damage {
		b = []byte("not a database")
	}
	return os.WriteFile(out, b, 0o600)
}

func newReplica(t *testing.T, at time.Time) *replica {
	t.Helper()
	ctx := context.Background()
	cipher, err := store.NewCipher("k", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	s, err := store.Open(ctx, store.Options{Dir: src, Cipher: cipher})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AdvanceTerm(ctx, 4, "a"); err != nil {
		t.Fatal(err)
	}
	// The live file after a clean close keeps the write-ahead log mode in its
	// header, as a database restored by Litestream does; a backup may not.
	dir := t.TempDir()
	s.Close()
	b, err := os.ReadFile(filepath.Join(src, store.CoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, store.CoreFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return &replica{good: filepath.Join(dir, store.CoreFile), at: at}
}

func TestStandbyAndRestoreTest(t *testing.T) {
	c := &clock{time.Unix(1_800_000_000, 0)}
	r := newReplica(t, c.now)
	dir := t.TempDir()
	var changes []bool
	o := ha.StandbyOptions{Dir: dir, Source: r, Now: c.Now,
		OnChange: func(s ha.StandbyStatus) { changes = append(changes, s.Stale) }}
	s, err := ha.NewStandby(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data := t.TempDir()
	if s.Install(ctx, data) == nil {
		t.Fatal("installed without a copy")
	}
	for range 4 {
		c.now = c.now.Add(time.Minute)
		r.at = c.now
		if err := s.Cycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	good := s.Status().CopyPath
	r.damage = true
	c.now = c.now.Add(10 * time.Minute)
	if s.Cycle(ctx) == nil {
		t.Fatal("damaged copy accepted")
	}
	if st := s.Status(); st.CopyPath != good || !st.Stale || st.LastError == "" {
		t.Fatalf("status %+v", st)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*")); len(m) != 2 {
		t.Errorf("files %v", m)
	}
	if !slices.Equal(changes, []bool{true}) {
		t.Errorf("changes %v", changes)
	}
	reopened, err := ha.NewStandby(o)
	if err != nil || reopened.Status().CopyPath != good {
		t.Fatalf("copy not taken up: %v %+v", err, reopened.Status())
	}

	test, err := ha.NewRestoreTest(ha.RestoreTestOptions{Dir: t.TempDir(), Source: r, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if !test.Due() || test.Once(ctx) == nil || test.Due() {
		t.Fatal("damaged replica passed")
	}
	c.now = c.now.Add(time.Hour)
	r.damage = false
	if !test.Due() || test.Once(ctx) != nil || test.Status().LastSuccess != c.now {
		t.Fatalf("status %+v", test.Status())
	}

	os.WriteFile(filepath.Join(data, store.CoreFile), []byte("old"), 0o600)
	if err := s.Install(ctx, data); err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(ctx, store.CoreDB, filepath.Join(data, store.CoreFile)); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(data, "core.db.before-takeover-*")); len(m) != 1 {
		t.Error("old database not kept")
	}
	r.damage = true
	if err := s.Cycle(ctx); err != nil {
		t.Error("restored while installed")
	}
}

func TestLagMonitor(t *testing.T) {
	c := &clock{time.Unix(10_000, 0)}
	r := &replica{at: c.now, down: true}
	var changes []bool
	beacons := 0
	m := ha.NewLagMonitor(ha.LagOptions{Replica: r, Now: c.Now,
		Beacon:   func(context.Context) error { beacons++; return nil },
		OnChange: func(s ha.Replication) { changes = append(changes, s.Behind) }})
	ctx := context.Background()
	for _, step := range []struct {
		after  time.Duration
		down   bool
		behind bool
	}{{time.Minute, true, false}, {5 * time.Minute, true, true}, {0, false, false}, {6 * time.Minute, false, true}} {
		c.now = c.now.Add(step.after)
		r.down = step.down
		if !step.down && step.after == 0 {
			r.at = c.now
		}
		if got := m.Check(ctx); got.Behind != step.behind {
			t.Errorf("%+v: %+v", step, got)
		}
	}
	if beacons != 4 || !slices.Equal(changes, []bool{true, false, true}) {
		t.Errorf("beacons %d changes %v", beacons, changes)
	}
}

type shared struct {
	replica
	ahead []bool
}

func (s *shared) Diverged(context.Context) (bool, error) {
	ahead := s.ahead[0]
	s.ahead = s.ahead[1:]
	return ahead, nil
}

func TestSecondWriter(t *testing.T) {
	c := &clock{time.Unix(10_000, 0)}
	r := &shared{replica: replica{at: c.now}, ahead: []bool{true, false, true, true, false}}
	var alerts []bool
	m := ha.NewLagMonitor(ha.LagOptions{Replica: r, Now: c.Now,
		OnChange: func(s ha.Replication) { alerts = append(alerts, s.Foreign) }})
	for i, want := range []bool{false, false, false, true, false} {
		if got := m.Check(context.Background()); got.Foreign != want || got.Behind != want {
			t.Errorf("check %d: %+v", i, got)
		}
	}
	if !slices.Equal(alerts, []bool{true, false}) {
		t.Errorf("alerts %v", alerts)
	}
}

type agents struct {
	total   int
	answers []ha.Observation
}

func (a *agents) PollPrimary(context.Context) (int, []ha.Observation, error) {
	return a.total, a.answers, nil
}

func obs(sees ...bool) []ha.Observation {
	out := make([]ha.Observation, len(sees))
	for i, s := range sees {
		out[i] = ha.Observation{ServerID: string(rune('a' + i)), SeesPrimary: s}
	}
	return out
}

func TestDetection(t *testing.T) {
	c := &clock{time.Unix(0, 0)}
	var reach error
	a := &agents{}
	w := ha.NewWatcher(ha.WatchOptions{Now: c.Now, Agents: a, Contact: func(context.Context) error { return reach }})
	reach = errors.New("down")
	repeated := []ha.Observation{{ServerID: "a"}, {ServerID: "a"}, {ServerID: "a"}}
	for _, step := range []struct {
		name    string
		after   time.Duration
		total   int
		answers []ha.Observation
		want    ha.PrimaryState
	}{
		{"not long enough", 30 * time.Second, 4, obs(false, false, false), ha.PrimaryUp},
		{"no answers", 40 * time.Second, 4, nil, ha.PrimarySilent},
		{"half", 0, 4, obs(false, false, true), ha.PrimarySilent},
		{"one agent repeating", 0, 4, repeated, ha.PrimarySilent},
		{"no agents", 0, 0, nil, ha.PrimarySilent},
		{"majority", 0, 4, obs(false, false, false), ha.PrimaryDead},
		{"they see it again", 0, 4, obs(true, true, true), ha.PrimarySilent},
	} {
		c.now = c.now.Add(step.after)
		a.total, a.answers = step.total, step.answers
		w.Step(context.Background())
		if w.State() != step.want {
			t.Errorf("%s: %s", step.name, w.State())
		}
	}
	reach = nil
	w.Step(context.Background())
	if w.State() != ha.PrimaryUp {
		t.Error("not up again")
	}
}

type terms struct {
	term    uint64
	holder  string
	fail    bool
	during  func()
	dropped int
}

func (t *terms) Promote(context.Context) (ha.TermStore, error) {
	if t.during != nil {
		t.during()
	}
	return t, nil
}
func (t *terms) Abandon(context.Context)                      { t.dropped++ }
func (t *terms) Term(context.Context) (uint64, string, error) { return t.term, t.holder, nil }
func (t *terms) AdvanceTerm(_ context.Context, n uint64, h string) error {
	if t.fail || n <= t.term {
		return store.ErrConflict
	}
	t.term, t.holder = n, h
	return nil
}

func TestTakeover(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.json")
	db := &terms{term: 4, holder: "a", fail: true}
	demoted := 0
	open := func() *ha.Controller {
		c, err := ha.NewController(ha.ControllerOptions{Self: "b", StatePath: path, Initial: ha.RoleStandby,
			Promoter: db, OnDemote: func(context.Context, ha.State) { demoted++ }})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := open()
	if err := c.TakeOver(ctx, ""); !errors.Is(err, ha.ErrNoApproval) {
		t.Fatal(err)
	}
	c.Observe(ctx, 9, "a")
	if c.State().Role != ha.RoleStandby {
		t.Fatal("an observation changed a standby's role")
	}
	if c.TakeOver(ctx, "owner") == nil || c.State().Role != ha.RoleStandby || db.dropped != 1 {
		t.Fatalf("failed takeover left %+v", c.State())
	}
	db.fail = false
	if err := c.TakeOver(ctx, "owner"); err != nil {
		t.Fatal(err)
	}
	if s := c.State(); s.Role != ha.RolePrimary || s.Term != 10 || db.term != 10 {
		t.Fatalf("%+v", s)
	}
	if err := c.TakeOver(ctx, "owner"); !errors.Is(err, ha.ErrNotStandby) {
		t.Fatal(err)
	}
	c.Observe(ctx, 3, "a")
	c.Observe(ctx, 11, "a")
	if c.State().Role != ha.RoleDemoted || demoted != 1 {
		t.Fatalf("%+v", c.State())
	}
	c = open()
	c.Observe(ctx, 12, "b")
	if c.State().Role != ha.RoleDemoted {
		t.Fatal("came back by itself")
	}
	db.during = func() { c.Observe(ctx, 50, "a") }
	if err := c.TakeOver(ctx, "owner"); !errors.Is(err, ha.ErrSuperseded) || c.State().Role != ha.RoleDemoted {
		t.Fatalf("%v %+v", err, c.State())
	}
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := ha.NewController(ha.ControllerOptions{Self: "b", StatePath: path, Initial: ha.RolePrimary}); err == nil {
		t.Error("damaged state accepted")
	}
}

func TestHeartbeat(t *testing.T) {
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	o := ha.HeartbeatOptions{URL: srv.URL + "/SECRET", AllowHTTP: true, Guard: probe.Guard{AllowLoopback: true}}
	h, err := ha.NewHeartbeat(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	status = 500
	o.Guard = probe.Guard{}
	blocked, _ := ha.NewHeartbeat(o)
	for _, hb := range []*ha.Heartbeat{h, blocked} {
		err := hb.Ping(context.Background())
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("err = %v", err)
		}
	}
	if ok, last := h.Status(); ok.IsZero() || last == "" {
		t.Error("status")
	}
}
