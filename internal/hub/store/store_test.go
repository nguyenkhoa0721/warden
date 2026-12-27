package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/policy"
)

var ctx = context.Background()

type clock struct{ t atomic.Int64 }

func (c *clock) now() time.Time          { return time.UnixMilli(c.t.Load()).UTC() }
func (c *clock) set(t time.Time)         { c.t.Store(t.UnixMilli()) }
func (c *clock) advance(d time.Duration) { c.t.Add(d.Milliseconds()) }

func testCipher(t testing.TB) *Cipher {
	t.Helper()
	c, err := NewCipher("k1", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func open(t testing.TB) (*Store, *clock) {
	t.Helper()
	c := &clock{}
	c.set(time.Now().Truncate(time.Hour))
	s, err := Open(ctx, Options{Dir: t.TempDir(), Cipher: testCipher(t), Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, c
}

func must[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func raw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db := must(sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)"))(t)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newServer(t testing.TB, s *Store, name string) string {
	t.Helper()
	return must(s.CreateServer(ctx, name, nil))(t).ID
}

func TestOpenMigratesAndRefusesNewerSchema(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	o := Options{Dir: dir, Cipher: testCipher(t)}
	s := must(Open(ctx, o))(t)
	for _, name := range []string{CoreFile, MetricsFile} {
		info := must(os.Stat(filepath.Join(dir, name)))(t)
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", name, info.Mode().Perm())
		}
		var mode string
		ok(t, raw(t, filepath.Join(dir, name)).QueryRow("PRAGMA journal_mode").Scan(&mode))
		if mode != "wal" {
			t.Errorf("%s journal mode = %s", name, mode)
		}
	}
	if _, err := s.core.r.Exec("DELETE FROM servers"); err == nil {
		t.Error("read pool accepted a write")
	}
	ok(t, s.Close())
	ok(t, must(Open(ctx, o))(t).Close())

	for _, name := range []string{CoreFile, MetricsFile} {
		db := raw(t, filepath.Join(dir, name))
		must(db.Exec("PRAGMA user_version = 99"))(t)
		_, err := Open(ctx, o)
		is(t, err, ErrSchemaTooNew)
		must(db.Exec("PRAGMA user_version = 1"))(t)
	}
}

func TestBackupAndVerify(t *testing.T) {
	s, _ := open(t)
	newServer(t, s, "web")
	must(s.AppendAudit(ctx, AuditEntry{ActorType: ActorUser, Actor: "u", Action: "a"}))(t)
	dir := filepath.Join(t.TempDir(), "b")
	ok(t, s.Backup(ctx, dir))
	is(t, s.Backup(ctx, dir), ErrConflict)
	ok(t, Verify(ctx, CoreDB, filepath.Join(dir, CoreFile)))
	ok(t, Verify(ctx, MetricsDB, filepath.Join(dir, MetricsFile)))

	restored := must(Open(ctx, Options{Dir: dir, Cipher: testCipher(t)}))(t)
	defer restored.Close()
	if got := must(restored.Servers(ctx))(t); len(got) != 1 {
		t.Fatalf("restored servers = %d", len(got))
	}

	bad := filepath.Join(t.TempDir(), "bad.db")
	ok(t, os.WriteFile(bad, bytes.Repeat([]byte("x"), 8192), 0o600))
	if Verify(ctx, CoreDB, bad) == nil {
		t.Error("garbage verified")
	}
	if Verify(ctx, CoreDB, bad+"missing") == nil {
		t.Error("missing file verified")
	}
}

// race runs fn from n goroutines released together.
func race(n int, fn func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			fn(i)
		})
	}
	close(start)
	wg.Wait()
}

func TestSingleUseSecretsUnderContention(t *testing.T) {
	s, c := open(t)
	srv := newServer(t, s, "web")
	const token = "enrollment-token-0123456789"
	must(s.CreateEnrollmentToken(ctx, srv, token))(t)
	u := must(s.CreateFirstOwner(ctx, "an"))(t)
	ok(t, s.ReplaceRecoveryCodes(ctx, u.ID, []string{"recovery-code-1"}))

	var tokens, codes atomic.Int32
	race(32, func(int) {
		if id, err := s.ConsumeEnrollmentToken(ctx, token); err == nil && id == srv {
			tokens.Add(1)
		} else if !errors.Is(err, ErrNotFound) {
			t.Error(err)
		}
		if _, err := s.ConsumeRecoveryCode(ctx, "recovery-code-1"); err == nil {
			codes.Add(1)
		} else if !errors.Is(err, ErrNotFound) {
			t.Error(err)
		}
	})
	if tokens.Load() != 1 || codes.Load() != 1 {
		t.Fatalf("token consumed %d times, code %d times", tokens.Load(), codes.Load())
	}

	must(s.CreateEnrollmentToken(ctx, srv, token+"2"))(t)
	c.advance(EnrollmentTTL)
	_, err := s.ConsumeEnrollmentToken(ctx, token+"2")
	is(t, err, ErrNotFound)

	var stored int
	ok(t, s.core.r.QueryRow(`SELECT COUNT(*) FROM enrollment_tokens WHERE hash = CAST(? AS BLOB)`, token).Scan(&stored))
	if stored != 0 {
		t.Error("token stored in the clear")
	}
}

func TestSequencesNeverRepeat(t *testing.T) {
	s, _ := open(t)
	var mu sync.Mutex
	seen := map[uint64]bool{}
	var highest uint64
	race(16, func(int) {
		for range 25 {
			n, err := s.AllocateSequence(ctx, "hub", "srv")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			if seen[n] {
				t.Errorf("sequence %d repeated", n)
			}
			seen[n], highest = true, max(highest, n)
			mu.Unlock()
		}
	})
	if len(seen) != 400 || highest != 400 {
		t.Fatalf("got %d numbers up to %d", len(seen), highest)
	}
	ok(t, s.RaiseSequenceFloor(ctx, 1000))
	ok(t, s.RaiseSequenceFloor(ctx, 5))
	for _, tc := range []struct {
		key, server string
		want        uint64
	}{{"hub", "srv", 1001}, {"hub", "srv", 1002}, {"signer", "srv", 1001}, {"hub", "new", 1001}} {
		if n := must(s.AllocateSequence(ctx, tc.key, tc.server))(t); n != tc.want {
			t.Errorf("%s/%s = %d, want %d", tc.key, tc.server, n, tc.want)
		}
	}
}

func TestCommandsAndOperations(t *testing.T) {
	s, c := open(t)
	a, b := newServer(t, s, "a"), newServer(t, s, "b")
	op := must(s.CreateOperation(ctx, Operation{Action: "traps.set", Servers: []OperationServer{{ServerID: a}}}))(t)
	cmd := Command{ID: NewID(), OperationID: op.ID, ServerID: a, KeyID: "hub", Sequence: 1, Kind: "set_traps",
		Payload: []byte("/root/secret-decoy"), Signature: []byte("sig"), ExpiresAt: c.now().Add(time.Minute)}
	ok(t, s.EnqueueCommand(ctx, cmd))
	dup := cmd
	dup.ID = NewID()
	is(t, s.EnqueueCommand(ctx, dup), ErrConflict)

	q := must(s.QueuedCommands(ctx, a))(t)
	if len(q) != 1 || string(q[0].Payload) != "/root/secret-decoy" {
		t.Fatalf("queued = %+v", q)
	}
	var stored []byte
	ok(t, s.core.r.QueryRow(`SELECT payload FROM commands`).Scan(&stored))
	if bytes.Contains(stored, cmd.Payload) {
		t.Error("payload stored in the clear")
	}
	ok(t, s.MarkCommandSent(ctx, cmd.ID))
	is(t, s.CompleteCommand(ctx, b, cmd.ID, CommandSucceeded, "", nil), ErrNotFound)
	ok(t, s.CompleteCommand(ctx, a, cmd.ID, CommandSucceeded, "", []byte("{}")))
	is(t, s.CompleteCommand(ctx, a, cmd.ID, CommandFailed, "", nil), ErrNotFound)

	ok(t, s.SetOperationServer(ctx, op.ID, OperationServer{ServerID: a, Status: OpSucceeded}))
	ok(t, s.SetOperationStatus(ctx, op.ID, OpSucceeded, time.Time{}))
	got := must(s.Operation(ctx, op.ID))(t)
	if got.Status != OpSucceeded || got.Servers[0].Status != OpSucceeded {
		t.Fatalf("operation = %+v", got)
	}
}

func TestCiphertextCannotMove(t *testing.T) {
	c := testCipher(t)
	sealed := must(c.Seal("traps", "location", "1", []byte("secret")))(t)
	for _, place := range [][3]string{{"traps", "location", "2"}, {"traps", "settings", "1"}, {"settings", "location", "1"}, {"trapsl", "ocation", "1"}} {
		_, err := c.Open(place[0], place[1], place[2], sealed)
		is(t, err, ErrDecrypt)
	}
	for _, damaged := range [][]byte{nil, {200}, sealed[:5], append(bytes.Clone(sealed[:len(sealed)-1]), sealed[len(sealed)-1]^1)} {
		_, err := c.Open("traps", "location", "1", damaged)
		is(t, err, ErrDecrypt)
	}
	rotated := must(NewCipher("k2", bytes.Repeat([]byte{9}, 32)))(t)
	_, err := rotated.Open("traps", "location", "1", sealed)
	is(t, err, ErrDecrypt)
	ok(t, rotated.AddKey("k1", bytes.Repeat([]byte{7}, 32)))
	if got := must(rotated.Open("traps", "location", "1", sealed))(t); string(got) != "secret" {
		t.Fatalf("got %q", got)
	}
	_, err = NewCipher("k", []byte("short"))
	is(t, err, ErrInvalid)

	s, _ := open(t)
	srv := newServer(t, s, "a")
	ok(t, s.SetTraps(ctx, srv, []Trap{{Kind: "file", Location: "/one"}, {Kind: "file", Location: "/two"}}))
	traps := must(s.Traps(ctx, srv))(t)
	must(s.core.w.Exec(`UPDATE traps SET location = (SELECT location FROM traps WHERE id = ?) WHERE id = ?`, traps[0].ID, traps[1].ID))(t)
	_, err = s.Traps(ctx, srv)
	is(t, err, ErrDecrypt)

	ok(t, s.SetSecret(ctx, "telegram", []byte("tok")))
	ok(t, s.SetSecret(ctx, "slack", []byte("hook")))
	_, err = s.Setting(ctx, "telegram")
	is(t, err, ErrNotFound)
	for _, v := range must(s.Settings(ctx))(t) {
		if v.Value != nil || !v.Secret {
			t.Errorf("setting %s exposes its value", v.Key)
		}
	}
	must(s.core.w.Exec(`UPDATE settings SET value = (SELECT value FROM settings WHERE key = 'slack') WHERE key = 'telegram'`))(t)
	_, err = s.Secret(ctx, "telegram")
	is(t, err, ErrDecrypt)
}

func TestAuditChain(t *testing.T) {
	for _, tc := range []struct {
		name, tamper string
		bad          int64
	}{
		{"changed field", `UPDATE audit_log SET detail = 'x' WHERE seq = 3`, 3},
		{"removed row", `DELETE FROM audit_log WHERE seq = 2`, 2},
		{"moved field boundary", `UPDATE audit_log SET actor = 'u a', action = '' WHERE seq = 4`, 4},
		{"rewritten hash", `UPDATE audit_log SET hash = zeroblob(32) WHERE seq = 1`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := open(t)
			for range 5 {
				must(s.AppendAudit(ctx, AuditEntry{ActorType: ActorUser, Actor: "u", Action: "a"}))(t)
			}
			ok(t, s.VerifyAudit(ctx))
			db := raw(t, filepath.Join(s.dir, CoreFile))
			if _, err := db.Exec(tc.tamper); err == nil || !strings.Contains(err.Error(), "append only") {
				t.Fatalf("tampering with triggers in place: %v", err)
			}
			if _, err := db.Exec(`INSERT OR REPLACE INTO audit_log SELECT * FROM audit_log WHERE seq = 3`); err == nil {
				t.Fatal("replace allowed")
			}
			must(db.Exec(`DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete`))(t)
			must(db.Exec(tc.tamper))(t)
			var broken *AuditError
			if err := s.VerifyAudit(ctx); !errors.As(err, &broken) || broken.Seq != tc.bad {
				t.Fatalf("verify = %v, want entry %d", err, tc.bad)
			}
		})
	}
}

func TestRetention(t *testing.T) {
	s, c := open(t)
	real := c.now()
	day := 24 * time.Hour
	srv := newServer(t, s, "a")
	event := func(id string) Event {
		return Event{ID: id, At: c.now(), ServerID: srv, Kind: "login.failed", Severity: wardenv1.Severity_SEVERITY_LOW}
	}

	c.set(real.Add(-400 * day))
	must(s.InsertEvents(ctx, []Event{event("ancient"), event("ancient-linked"), event("ancient-open")}))(t)
	closed := must(s.CreateIncident(ctx, Incident{ServerID: srv, Title: "c", Severity: IncidentLow}, []string{"ancient-linked"}))(t)
	ok(t, s.CloseIncident(ctx, closed.ID, "u", ""))
	still := must(s.CreateIncident(ctx, Incident{ServerID: srv, Title: "o", Severity: IncidentLow}, []string{"ancient-open"}))(t)
	for range pruneBatch + 3 {
		must(s.AppendAudit(ctx, AuditEntry{ActorType: ActorHub, Action: "old"}))(t)
	}
	c.set(real.Add(-91 * day))
	must(s.InsertEvents(ctx, []Event{event("old")}))(t)
	c.set(real)
	must(s.InsertEvents(ctx, []Event{event("new")}))(t)
	must(s.AppendAudit(ctx, AuditEntry{ActorType: ActorHub, Action: "new"}))(t)

	must(s.Prune(ctx))(t)
	for id, want := range map[string]error{"ancient": ErrNotFound, "ancient-linked": ErrNotFound, "old": ErrNotFound, "ancient-open": nil, "new": nil} {
		if _, err := s.Event(ctx, id); !errors.Is(err, want) {
			t.Errorf("event %s: %v, want %v", id, err, want)
		}
	}
	_, err := s.Incident(ctx, closed.ID)
	is(t, err, ErrNotFound)
	must(s.Incident(ctx, still.ID))(t)
	log := must(s.AuditLog(ctx, PageRequest{}))(t)
	if len(log.Items) != 1 || log.Items[0].Action != "new" {
		t.Fatalf("audit log = %d entries", len(log.Items))
	}
	ok(t, s.VerifyAudit(ctx))
	must(s.AppendAudit(ctx, AuditEntry{ActorType: ActorHub, Action: "after"}))(t)
	ok(t, s.VerifyAudit(ctx))
}

func TestEvents(t *testing.T) {
	s, c := open(t)
	attrs := map[string]string{}
	for i := range 100 {
		attrs[fmt.Sprint(i)] = strings.Repeat("é", 2000)
	}
	batch := []Event{
		{ID: "1", ServerID: "a", Kind: "login.succeeded", Attributes: attrs},
		{ID: "2", ServerID: "a", Kind: "login.failed", At: c.now().Add(24 * time.Hour)},
		{ID: "3", ServerID: "b", Kind: "file.changed"},
		{ID: "1", ServerID: "a", Kind: "login.succeeded"},
	}
	if n := must(s.InsertEvents(ctx, batch))(t); len(n) != 3 {
		t.Fatalf("new = %v", n)
	}
	if n := must(s.InsertEvents(ctx, batch))(t); len(n) != 0 {
		t.Fatalf("resent = %v", n)
	}
	e := must(s.Event(ctx, "1"))(t)
	if len(e.Attributes) != 32 || len(e.Attributes["0"]) > 1024 {
		t.Errorf("attributes not bounded: %d", len(e.Attributes))
	}
	if got := must(s.Event(ctx, "2"))(t).At; got.After(c.now()) {
		t.Errorf("future time kept: %v", got)
	}
	logins := must(s.Events(ctx, EventFilter{ServerID: "a", Category: "login"}, PageRequest{}))(t)
	changes := must(s.Changes(ctx, EventFilter{}, PageRequest{}))(t)
	if len(logins.Items) != 2 || len(changes.Items) != 2 {
		t.Fatalf("logins %d changes %d", len(logins.Items), len(changes.Items))
	}
}

func TestCursorIsStable(t *testing.T) {
	s, c := open(t)
	add := func(from, to int, at time.Time) {
		var batch []Event
		for i := from; i < to; i++ {
			batch = append(batch, Event{ID: fmt.Sprintf("e%03d", i), At: at, Kind: "file.changed"})
		}
		must(s.InsertEvents(ctx, batch))(t)
	}
	add(10, 35, c.now()) // all the same instant: the ID breaks the tie
	seen := map[string]bool{}
	p := PageRequest{Limit: 10}
	for {
		page := must(s.Events(ctx, EventFilter{}, p))(t)
		for _, e := range page.Items {
			if seen[e.ID] {
				t.Fatalf("%s returned twice", e.ID)
			}
			seen[e.ID] = true
		}
		if page.NextCursor == "" {
			break
		}
		c.advance(time.Second)
		add(100+len(seen), 101+len(seen), c.now()) // newer rows must not shift pages
		must(s.core.w.Exec(`DELETE FROM events WHERE id = ?`, page.Items[0].ID))(t)
		p.Cursor = page.NextCursor
	}
	if len(seen) != 25 {
		t.Fatalf("saw %d rows", len(seen))
	}
	_, err := s.Events(ctx, EventFilter{}, PageRequest{Cursor: "!!"})
	is(t, err, ErrInvalid)

	for range 3 {
		must(s.AppendAudit(ctx, AuditEntry{Action: "a"}))(t)
	}
	first := must(s.AuditLog(ctx, PageRequest{Limit: 2}))(t)
	rest := must(s.AuditLog(ctx, PageRequest{Limit: 2, Cursor: first.NextCursor}))(t)
	if len(rest.Items) != 1 || rest.Items[0].Seq != 1 || rest.NextCursor != "" {
		t.Fatalf("second audit page = %+v", rest)
	}
}

func TestMetricsRollupAndRetention(t *testing.T) {
	s, c := open(t)
	srv := newServer(t, s, "a")
	start := c.now()
	sample := func(at time.Time, cpu float64) Sample {
		return Sample{ServerID: srv, At: at, CPU: cpu, MemoryUsed: 1, MemoryTotal: 4}
	}
	c.advance(30 * time.Minute)
	batch := []Sample{sample(start, 10), sample(start.Add(15*time.Second), 20), sample(start.Add(time.Minute), 60)}
	if n := must(s.InsertMetrics(ctx, batch))(t); n != 3 {
		t.Fatalf("kept %d", n)
	}
	if n := must(s.InsertMetrics(ctx, append(batch, sample(start.Add(-72*time.Hour), 1), sample(c.now().Add(time.Hour), 1))))(t); n != 0 {
		t.Fatalf("kept %d duplicate, stale or future samples", n)
	}
	must(s.Rollup(ctx))(t)
	check := func(span time.Duration, resolution int, want ...float64) {
		t.Helper()
		got := must(s.QueryMetrics(ctx, srv, start.Add(-time.Minute), start.Add(-time.Minute+span)))(t)
		if got.ResolutionSeconds != resolution || fmt.Sprint(got.CPU) != fmt.Sprint(want) {
			t.Fatalf("span %v: %d %v, want %d %v", span, got.ResolutionSeconds, got.CPU, resolution, want)
		}
		if len(want) > 0 && got.Memory[0] != 25 {
			t.Fatalf("memory = %v", got.Memory)
		}
	}
	check(time.Hour, 15, 10, 20, 60)
	check(24*time.Hour, 60, 15, 60)
	check(30*24*time.Hour, 900, 30) // weighted by samples, not by minute

	// A late sample is folded into averages already computed.
	must(s.InsertMetrics(ctx, []Sample{sample(start.Add(30*time.Second), 90)}))(t)
	must(s.Rollup(ctx))(t)
	check(24*time.Hour, 60, 40, 60)
	check(30*24*time.Hour, 900, 45)

	if got := must(s.LatestMetrics(ctx, []string{srv, "none"}))(t); len(got) != 1 || got[srv].CPU != 60 {
		t.Fatalf("latest = %+v", got)
	}
	c.advance(3 * 24 * time.Hour)
	must(s.PruneMetrics(ctx))(t)
	check(time.Hour, 15)
	check(24*time.Hour, 60, 40, 60)
	c.advance(20 * 24 * time.Hour)
	must(s.PruneMetrics(ctx))(t)
	check(24*time.Hour, 60)
	check(30*24*time.Hour, 900, 45)
}

// Exercises every area once, so that no statement is broken.
func TestAreas(t *testing.T) {
	s, c := open(t)
	g := must(s.CreateServer(ctx, "a", nil))(t)
	b := newServer(t, s, "b")
	grp := must(s.CreateGroup(ctx, "web"))(t)
	name := "a2"
	ok(t, s.UpdateServer(ctx, g.ID, ServerEdit{Name: &name, GroupIDs: &[]string{grp.ID}}))
	is(t, s.UpdateServer(ctx, "none", ServerEdit{Name: &name}), ErrNotFound)
	_, err := s.CreateServer(ctx, "b", nil)
	is(t, err, ErrConflict)
	ok(t, s.ReportServer(ctx, g.ID, ServerReport{OS: "debian", SSHPort: 22, Host: []byte(`{}`)}))
	ok(t, s.TouchServer(ctx, g.ID, c.now()))
	ok(t, s.SetServerStatus(ctx, g.ID, ServerOnline))
	ok(t, s.SetFirewallMode(ctx, g.ID, "enforce"))
	if !must(s.SetAddresses(ctx, g.ID, AddressPublic, []string{"203.0.113.1"}))(t) ||
		must(s.SetAddresses(ctx, g.ID, AddressPublic, []string{"203.0.113.1"}))(t) {
		t.Error("address change not detected correctly")
	}
	v6 := []string{"2001:DB8:0::1"}
	must(s.SetAddresses(ctx, g.ID, AddressPrivate, v6))(t)
	c.advance(time.Minute)
	if must(s.SetAddresses(ctx, g.ID, AddressPrivate, v6))(t) {
		t.Error("another spelling counted as a change")
	}
	var age int64
	ok(t, s.core.r.QueryRow(`SELECT last_seen - first_seen FROM server_addresses WHERE kind = 'private'`).Scan(&age))
	if age != time.Minute.Milliseconds() {
		t.Errorf("first_seen reset: age %d", age)
	}
	c.advance(-time.Minute)
	ok(t, s.SetRelay(ctx, Relay{ServerID: g.ID, Enabled: true}))
	got := must(s.Server(ctx, g.ID))(t)
	if got.Name != "a2" || len(got.GroupIDs) != 1 || len(got.PublicIPs) != 1 || !got.IsRelay {
		t.Fatalf("server = %+v", got)
	}
	ok(t, s.UpdateGroup(ctx, grp.ID, &name, &[]string{g.ID, b}))
	if gs := must(s.Groups(ctx))(t); len(gs[0].ServerIDs) != 2 {
		t.Fatalf("groups = %+v", gs)
	}

	iso := must(s.StartIsolation(ctx, g.ID, "u", "hacked"))(t)
	_, err = s.StartIsolation(ctx, g.ID, "u", "again")
	is(t, err, ErrConflict)
	ok(t, s.SetServerStatus(ctx, g.ID, ServerOnline))
	if must(s.Server(ctx, g.ID))(t).Status != ServerIsolated {
		t.Error("isolation overwritten by status")
	}
	ok(t, s.SetIsolationEvidence(ctx, iso.ID, "s3://x", "ab"))
	ok(t, s.ReleaseIsolation(ctx, g.ID, "u", "rebuilt"))
	must(s.Isolations(ctx, false, PageRequest{}))(t)

	ok(t, s.AddCertificate(ctx, Certificate{Serial: "1", ServerID: g.ID, NotAfter: c.now()}))
	ok(t, s.RevokeCertificates(ctx, g.ID))
	if must(s.Certificate(ctx, "1"))(t).RevokedAt.IsZero() || len(must(s.Certificates(ctx, g.ID))(t)) != 1 {
		t.Error("certificate not revoked")
	}

	v := must(s.SavePolicy(ctx, 0, []policy.Rule{{ID: "r", Ports: "80"}}, "u", ""))(t)
	_, err = s.SavePolicy(ctx, 0, nil, "u", "")
	is(t, err, ErrConflict)
	if must(s.CurrentPolicy(ctx))(t).Rules[0].Ports != "80" || must(s.Policy(ctx, v.Version))(t).Version != 1 {
		t.Error("policy")
	}
	must(s.PolicyVersions(ctx, PageRequest{}))(t)
	ok(t, s.SetServerFirewall(ctx, ServerFirewall{ServerID: g.ID, Revision: 1, Conflicts: []string{"ufw"}}))
	must(s.ServerFirewalls(ctx))(t)
	ok(t, s.OpenPath(ctx, "r", policy.PathIP))
	must(s.PathMigrations(ctx))(t)
	ok(t, s.ClosePath(ctx, "r"))

	obs := []Traffic{{SourceIP: "198.51.100.1", Protocol: "tcp", Port: 80, Path: policy.PathIP, Connections: 2, FirstSeen: c.now(), LastSeen: c.now()}}
	ok(t, s.AddTraffic(ctx, g.ID, obs))
	ok(t, s.AddTraffic(ctx, g.ID, obs))
	if tr := must(s.TrafficSince(ctx, g.ID, c.now()))(t); tr[0].Connections != 4 {
		t.Errorf("traffic = %+v", tr)
	}
	sug := []Suggestion{{Fingerprint: "f", Kind: "allow", LastSeenAt: c.now()}}
	ok(t, s.SaveSuggestions(ctx, sug))
	ok(t, s.SetSuggestionStatus(ctx, must(s.Suggestions(ctx))(t)[0].ID, SuggestionDismissed))
	ok(t, s.SaveSuggestions(ctx, sug))
	if len(must(s.Suggestions(ctx))(t)) != 0 {
		t.Error("dismissal lost")
	}

	ban, created, err := s.AddBan(ctx, Ban{CIDR: "198.51.100.9", ExpiresAt: c.now().Add(time.Hour)})
	ok(t, err)
	again, created2, err := s.AddBan(ctx, Ban{CIDR: "198.51.100.9/32", ExpiresAt: c.now().Add(2 * time.Hour)})
	ok(t, err)
	if !created || created2 || again.ID != ban.ID || !again.ExpiresAt.After(ban.ExpiresAt) {
		t.Errorf("ban not extended: %+v %+v", ban, again)
	}
	_, _, err = s.AddBan(ctx, Ban{CIDR: "nonsense", ExpiresAt: c.now().Add(time.Hour)})
	is(t, err, ErrInvalid)
	must(s.Bans(ctx, PageRequest{}))(t)
	must(s.ActiveBans(ctx))(t)
	if must(s.CountBans(ctx, "198.51.100.9", c.now()))(t) != 1 {
		t.Error("ban count")
	}
	must(s.RemoveBan(ctx, ban.ID))(t)
	_, err = s.RemoveBan(ctx, ban.ID)
	is(t, err, ErrNotFound)
	ok(t, s.SetAllowlist(ctx, []AllowEntry{{CIDR: "10.0.0.1/8"}}, "u"))
	if must(s.Allowlist(ctx))(t)[0].CIDR != "10.0.0.0/8" {
		t.Error("allowlist not canonical")
	}

	ok(t, s.SetMeshPeer(ctx, MeshPeer{ServerID: g.ID, PublicKey: "k", MeshIP: "10.90.0.1"}))
	is(t, s.SetMeshPeer(ctx, MeshPeer{ServerID: b, PublicKey: "k2", MeshIP: "10.90.0.1"}), ErrConflict)
	is(t, s.SetMeshPeer(ctx, MeshPeer{ServerID: "none", PublicKey: "k3", MeshIP: "10.90.0.3"}), ErrNotFound)
	ok(t, s.SetMeshRoute(ctx, b, g.ID, "relays", []string{b}))
	ok(t, s.SetMeshLinkStatus(ctx, MeshLink{ServerA: g.ID, ServerB: b, ActivePath: "direct"}))
	if l := must(s.MeshLinks(ctx))(t); len(l) != 1 || l[0].Route != "relays" || l[0].ActivePath != "direct" {
		t.Errorf("links = %+v", l)
	}
	must(s.MeshPeers(ctx))(t)
	must(s.Relays(ctx))(t)
	ok(t, s.DeleteMeshPeer(ctx, g.ID))

	ok(t, s.SetBaseline(ctx, g.ID, BaselineFile, []BaselineItem{{Key: "/etc/passwd", Value: "h"}}))
	must(s.Baseline(ctx, g.ID, BaselineFile))(t)
	ok(t, s.DeleteBaseline(ctx, g.ID, BaselineFile, "/etc/passwd"))
	src := LoginSource{ServerID: g.ID, User: "root", Kind: SourceIP, Value: "198.51.100.1"}
	if must(s.ObserveLogin(ctx, src, false))(t) || !must(s.ObserveLogin(ctx, src, true))(t) {
		t.Error("login source knowledge")
	}
	ok(t, s.SetTraps(ctx, g.ID, []Trap{{Kind: "user", Location: "backup"}}))
	ok(t, s.SetTrapIgnored(ctx, must(s.Traps(ctx, g.ID))(t)[0].ID, []string{"/usr/bin/updatedb"}))
	term := must(s.StartTerminalSession(ctx, TerminalSession{ServerID: g.ID, CertKeyID: "c1"}))(t)
	ok(t, s.EndTerminalSession(ctx, term.ID, "rec"))
	must(s.TerminalSessionByCertKeyID(ctx, "c1"))(t)
	must(s.TerminalSessions(ctx, PageRequest{}))(t)

	owner := must(s.CreateFirstOwner(ctx, "an"))(t)
	_, err = s.CreateFirstOwner(ctx, "eve")
	is(t, err, ErrConflict)
	is(t, s.DeleteUser(ctx, owner.ID), ErrConflict)
	viewer := must(s.CreateUser(ctx, "vi", RoleViewer))(t)
	pk := must(s.AddPasskey(ctx, Passkey{UserID: viewer.ID, CredentialID: []byte("c"), Credential: []byte("d")}))(t)
	ok(t, s.UsePasskey(ctx, pk.ID, []byte("e")))
	must(s.PasskeyByCredentialID(ctx, []byte("c")))(t)
	must(s.Passkeys(ctx, viewer.ID))(t)
	is(t, s.DeletePasskey(ctx, owner.ID, pk.ID), ErrNotFound)
	ok(t, s.DeletePasskey(ctx, viewer.ID, pk.ID))
	const token = "session-token-0123456789"
	ok(t, s.CreateSession(ctx, token, viewer.ID, false, time.Hour))
	ok(t, s.TouchSession(ctx, token))
	if must(s.Session(ctx, token))(t).User.Name != "vi" {
		t.Error("session user")
	}
	c.advance(time.Hour)
	_, err = s.Session(ctx, token)
	is(t, err, ErrNotFound)
	ok(t, s.DeleteSession(ctx, token))
	ok(t, s.DeleteUserSessions(ctx, viewer.ID))
	ok(t, s.DeleteUser(ctx, viewer.ID))
	must(s.Users(ctx))(t)

	const secret = "ai-secret-0123456789abc"
	ai := must(s.CreateAIClient(ctx, AIClient{Name: "bot", Level: AIRead, Enabled: true}, secret))(t)
	must(s.AuthenticateAIClient(ctx, ai.ID, secret))(t)
	_, err = s.AuthenticateAIClient(ctx, ai.ID, secret+"x")
	is(t, err, ErrNotFound)
	ok(t, s.UpdateAIClient(ctx, ai))
	ok(t, s.DisableAllAIClients(ctx))
	_, err = s.AuthenticateAIClient(ctx, ai.ID, secret)
	is(t, err, ErrNotFound)
	must(s.AIClient(ctx, ai.ID))(t)
	must(s.AIClients(ctx))(t)
	ok(t, s.RecordAICall(ctx, AICall{ClientID: ai.ID, Tool: "list_servers"}))
	must(s.AICalls(ctx, PageRequest{}))(t)
	if must(s.CountAICalls(ctx, ai.ID, "list_servers", c.now()))(t) != 1 {
		t.Error("ai call count")
	}
	ok(t, s.DeleteAIClient(ctx, ai.ID))

	p := must(s.CreateProposal(ctx, Proposal{Action: "server.isolate", ExpiresAt: c.now().Add(30 * time.Minute)}))(t)
	ok(t, s.DecideProposal(ctx, p.ID, ProposalApproved, "u"))
	is(t, s.DecideProposal(ctx, p.ID, ProposalRejected, "u"), ErrConflict)
	is(t, s.DecideProposal(ctx, "none", ProposalRejected, "u"), ErrNotFound)
	late := must(s.CreateProposal(ctx, Proposal{ExpiresAt: c.now().Add(time.Minute)}))(t)
	ap := must(s.CreateApproval(ctx, Approval{UserID: "u", Payload: []byte("p"), Hash: []byte("h"), ExpiresAt: c.now().Add(time.Minute)}))(t)
	is(t, s.ConsumeApproval(ctx, ap.ID, "other", nil, "op"), ErrNotFound)
	ok(t, s.ConsumeApproval(ctx, ap.ID, "u", []byte("sig"), "op"))
	is(t, s.ConsumeApproval(ctx, ap.ID, "u", []byte("sig"), "op"), ErrConflict)
	if a := must(s.Approval(ctx, ap.ID))(t); string(a.Payload) != "p" || a.OperationID != "op" {
		t.Errorf("approval = %+v", a)
	}
	c.advance(time.Hour)
	if must(s.Proposal(ctx, late.ID))(t).Status != ProposalExpired ||
		len(must(s.Proposals(ctx, ProposalExpired, PageRequest{}))(t).Items) != 1 ||
		len(must(s.Proposals(ctx, ProposalPending, PageRequest{}))(t).Items) != 0 {
		t.Error("proposal expiry")
	}
	is(t, s.DecideProposal(ctx, late.ID, ProposalApproved, "u"), ErrConflict)

	in := must(s.CreateIncident(ctx, Incident{ServerID: g.ID, Title: "t", Severity: IncidentHigh,
		SuggestedActions: []SuggestedAction{{Action: "server.isolate"}}}, nil))(t)
	must(s.InsertEvents(ctx, []Event{{ID: "x", ServerID: g.ID, Kind: "trap.touched"}}))(t)
	ok(t, s.UpdateIncident(ctx, in, []string{"x"}))
	is(t, s.UpdateIncident(ctx, in, []string{"missing"}), ErrNotFound)
	must(s.ActiveIncident(ctx, g.ID, c.now().Add(-time.Hour)))(t)
	ok(t, s.AcknowledgeIncident(ctx, in.ID, "u", "seen"))
	ok(t, s.CloseIncident(ctx, in.ID, "u", "done"))
	is(t, s.CloseIncident(ctx, in.ID, "u", ""), ErrConflict)
	is(t, s.CloseIncident(ctx, "none", "u", ""), ErrNotFound)
	ok(t, s.ReopenIncident(ctx, in.ID, "u", ""))
	list := must(s.Incidents(ctx, IncidentFilter{Statuses: []string{"open", "closed"}, Severity: IncidentHigh, ServerID: g.ID}, PageRequest{}))(t)
	if len(list.Items) != 1 || list.Items[0].ServerName != "a2" || len(list.Items[0].SuggestedActions) != 1 ||
		len(must(s.IncidentTimeline(ctx, in.ID))(t)) != 1 || len(must(s.IncidentNotes(ctx, in.ID))(t)) != 3 {
		t.Errorf("incident = %+v", list.Items)
	}

	ok(t, s.SetSetting(ctx, "k", []byte("v")))
	must(s.Setting(ctx, "k"))(t)
	ok(t, s.DeleteSetting(ctx, "k"))
	ok(t, s.AdvanceTerm(ctx, 2, "hub-b"))
	is(t, s.AdvanceTerm(ctx, 2, "hub-a"), ErrConflict)
	if term, hub, err := s.Term(ctx); err != nil || term != 2 || hub != "hub-b" {
		t.Error("term", term, hub, err)
	}
	ok(t, s.SetServerState(ctx, g.ID, "processes", []byte("[]")))
	if _, _, err := s.ServerState(ctx, g.ID, "processes"); err != nil {
		t.Error(err)
	}
	must(s.UnfinishedOperations(ctx))(t)
	must(s.ExpireCommands(ctx))(t)
	if n, _, err := s.AuditHead(ctx); err != nil || n != 0 {
		t.Error("audit head", n, err)
	}

	ok(t, s.DeleteGroup(ctx, grp.ID))
	ok(t, s.DeleteServer(ctx, g.ID))
	_, err = s.Server(ctx, g.ID)
	is(t, err, ErrNotFound)
	ok(t, Verify(ctx, CoreDB, filepath.Join(s.dir, CoreFile)))
}

func TestHotQueriesUseIndexes(t *testing.T) {
	s, _ := open(t)
	cursor := PageRequest{Cursor: encodeCursor(1, "x")}
	paged := func(query string, w where, key, id string) (string, []any) {
		q, args, err := pageQuery(cursor, query, w, key, id)
		ok(t, err)
		return q, args
	}
	changes := func(f EventFilter) where {
		w := f.where()
		w.add("is_change = 1")
		return w
	}
	since := time.Now()
	check := func(name string, db *sql.DB, index, q string, args []any) {
		t.Helper()
		steps := must(collect(ctx, db, func(r scanner) (string, error) {
			var a, b, c int
			var detail string
			return detail, r.Scan(&a, &b, &c, &detail)
		}, "EXPLAIN QUERY PLAN "+q, args...))(t)
		plan := strings.Join(steps, "; ")
		if !strings.Contains(plan, index) || strings.Contains(plan, "TEMP B-TREE") {
			t.Errorf("%s: want %q without sorting, got %s", name, index, plan)
		}
	}
	for name, tc := range map[string]struct {
		filter EventFilter
		index  string
		change bool
	}{
		"all events":      {EventFilter{}, "events_time", false},
		"server events":   {EventFilter{ServerID: "a"}, "events_server ", false},
		"server logins":   {EventFilter{ServerID: "a", Category: "login"}, "events_server_category", false},
		"category":        {EventFilter{Category: "file"}, "events_category", false},
		"changes":         {EventFilter{Until: since}, "events_changes", true},
		"server changes":  {EventFilter{ServerID: "a", Since: since}, "events_server_changes", true},
		"one kind":        {EventFilter{Kind: "ban.added"}, "events_category", false},
		"server and kind": {EventFilter{ServerID: "a", Kind: "job.added"}, "events_server_category", false},
	} {
		w := tc.filter.where()
		if tc.change {
			w = changes(tc.filter)
		}
		q, args := paged(eventColumns, w, "at", "id")
		check(name, s.core.r, tc.index, q, args)
	}
	var byServer, byStatus where
	byServer.add("i.server_id = ?", "a")
	byStatus.add("i.status IN (?)", "open")
	for _, tc := range []struct {
		name, index string
		w           where
	}{{"incidents", "incidents_opened", where{}}, {"server incidents", "incidents_server", byServer}, {"open incidents", "incidents_status", byStatus}} {
		q, args := paged(incidentColumns, tc.w, "i.opened_at", "i.id")
		check(tc.name, s.core.r, tc.index, q, args)
	}
	q, args := paged(auditColumns, where{}, "seq", "''")
	check("audit", s.core.r, "PRIMARY KEY", q, args)
	check("deployment", s.core.r, "events_deployment", completeDeploymentQuery, []any{"$.commit", "a", "u"})
	check("command queue", s.core.r, "commands_queue", queuedQuery, []any{"a", 1})
	q, args = paged(operationColumns, statusFilter([]string{OpAwaitingConfirmation}), "created_at", "id")
	check("operations by status", s.core.r, "operations_status", q, args)
	var all, one where
	all.add("blocked = 1")
	one.add("blocked = 1")
	one.add("server_id = ?", "a")
	q, args = paged(trafficColumns, all, "last_seen", "id")
	check("blocked connections", s.core.r, "traffic_blocked", q, args)
	q, args = paged(trafficColumns, one, "last_seen", "id")
	check("server blocked connections", s.core.r, "traffic_server_blocked", q, args)
	for table, resolution := range map[string]time.Duration{"metrics_raw": time.Hour, "metrics_1m": 24 * time.Hour, "metrics_15m": 30 * 24 * time.Hour} {
		if got, _ := metricsTable(resolution); got != table {
			t.Fatalf("table for %v = %s", resolution, got)
		}
		check(table, s.metrics.r, "USING PRIMARY KEY (server_id=? AND at>? AND at<?)", seriesQuery(table), []any{"a", 1, 2})
	}
}
