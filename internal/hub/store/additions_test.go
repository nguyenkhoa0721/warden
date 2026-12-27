package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"warden/internal/core"
	"warden/internal/hub/alert"
	"warden/internal/policy"
)

func TestOpenReadOnly(t *testing.T) {
	s, c := open(t)
	srv := newServer(t, s, "a")
	must(s.InsertMetrics(ctx, []Sample{{ServerID: srv, At: c.now(), CPU: 5}}))(t)
	probe := must(s.CreateProbe(ctx, Probe{Name: "p", Kind: "tcp", Address: "a:1"}))(t)
	dir := filepath.Join(t.TempDir(), "copy")
	ok(t, s.Backup(ctx, dir))
	o := Options{Dir: dir, Cipher: testCipher(t), Now: c.now}

	for _, withMetrics := range []bool{true, false} {
		if !withMetrics {
			ok(t, os.Remove(filepath.Join(dir, MetricsFile)))
		}
		before := must(os.ReadFile(filepath.Join(dir, CoreFile)))(t)
		r := must(OpenReadOnly(ctx, o))(t)
		if len(must(r.Servers(ctx))(t)) != 1 || len(must(r.Probes(ctx))(t)) != 1 {
			t.Fatal("reads")
		}
		series := must(r.QueryMetrics(ctx, srv, c.now().Add(-time.Hour), c.now()))(t)
		latest := must(r.LatestMetrics(ctx, []string{srv}))(t)
		if (len(series.At) == 1) != withMetrics || (len(latest) == 1) != withMetrics {
			t.Fatalf("metrics present %v: %d %d", withMetrics, len(series.At), len(latest))
		}
		must(r.ProbeHistory(ctx, probe.ID, time.Time{}))(t)
		_, _, err := r.ServerState(ctx, srv, "ports")
		is(t, err, ErrNotFound)
		ok(t, r.VerifyAudit(ctx))

		for name, write := range map[string]func() error{
			"create server": func() error { _, err := r.CreateServer(ctx, "b", nil); return err },
			"update":        func() error { return r.SetServerStatus(ctx, srv, ServerOnline) },
			"sequence":      func() error { _, err := r.AllocateSequence(ctx, "k", srv); return err },
			"audit":         func() error { _, err := r.AppendAudit(ctx, AuditEntry{}); return err },
			"events":        func() error { _, err := r.InsertEvents(ctx, []Event{{ID: "1", Kind: "a.b"}}); return err },
			"metrics":       func() error { _, err := r.InsertMetrics(ctx, nil); return err },
			"state":         func() error { return r.SetServerState(ctx, srv, "ports", nil) },
			"rollup":        func() error { _, err := r.Rollup(ctx); return err },
			"prune":         func() error { _, err := r.Prune(ctx); return err },
			"prune metrics": func() error { _, err := r.PruneMetrics(ctx); return err },
			"probe result":  func() error { return r.RecordProbeResult(ctx, ProbeResult{ProbeID: probe.ID}) },
			"delete probe":  func() error { return r.DeleteProbe(ctx, probe.ID) },
			"session":       func() error { return r.CreateSession(ctx, "token-0123456789-0123", "u", false, time.Hour) },
			"backup":        func() error { return r.Backup(ctx, t.TempDir()) },
		} {
			if err := write(); !errors.Is(err, ErrReadOnly) {
				t.Errorf("%s: %v", name, err)
			}
		}
		ok(t, r.Close())
		if !bytes.Equal(before, must(os.ReadFile(filepath.Join(dir, CoreFile)))(t)) {
			t.Error("core.db changed")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, MetricsFile)); err == nil {
		t.Error("metrics.db created")
	}

	// A live database in WAL mode opens too.
	ok(t, must(OpenReadOnly(ctx, Options{Dir: s.dir, Cipher: testCipher(t)}))(t).Close())

	db := raw(t, filepath.Join(dir, CoreFile))
	for version, want := range map[string]error{"0": ErrSchemaTooOld, "99": ErrSchemaTooNew} {
		must(db.Exec("PRAGMA user_version = " + version))(t)
		_, err := OpenReadOnly(ctx, o)
		is(t, err, want)
	}
	_, err := OpenReadOnly(ctx, Options{Dir: t.TempDir(), Cipher: testCipher(t)})
	is(t, err, os.ErrNotExist)
}

func TestOperationsByStatus(t *testing.T) {
	s, c := open(t)
	for _, status := range []string{OpAwaitingConfirmation, OpSucceeded, OpAwaitingConfirmation, OpAwaitingConfirmation} {
		must(s.CreateOperation(ctx, Operation{Action: "firewall.apply", Status: status, Servers: []OperationServer{{ServerID: "a"}}}))(t)
		c.advance(time.Second)
	}
	first := must(s.Operations(ctx, []string{OpAwaitingConfirmation}, PageRequest{Limit: 2}))(t)
	rest := must(s.Operations(ctx, []string{OpAwaitingConfirmation}, PageRequest{Limit: 2, Cursor: first.NextCursor}))(t)
	if len(first.Items) != 2 || len(rest.Items) != 1 || rest.NextCursor != "" || len(rest.Items[0].Servers) != 1 {
		t.Fatalf("pages = %+v %+v", first, rest)
	}
	if n := len(must(s.Operations(ctx, nil, PageRequest{}))(t).Items); n != 4 {
		t.Fatalf("all = %d", n)
	}
}

func TestBlockedTraffic(t *testing.T) {
	s, c := open(t)
	a, b := newServer(t, s, "a"), newServer(t, s, "b")
	obs := func(ip string, blocked bool) Traffic {
		return Traffic{SourceIP: ip, Protocol: "tcp", Port: 22, Path: policy.PathIP, Blocked: blocked, Connections: 1,
			FirstSeen: c.now(), LastSeen: c.now()}
	}
	ok(t, s.AddTraffic(ctx, a, []Traffic{obs("198.51.100.1", false), obs("198.51.100.1", true)}))
	c.advance(time.Second)
	ok(t, s.AddTraffic(ctx, b, []Traffic{obs("198.51.100.2", true)}))

	all := must(s.TrafficSince(ctx, a, time.Time{}))(t)
	allowed := must(s.AllowedTrafficSince(ctx, a, time.Time{}))(t)
	if len(all) != 2 || all[0].Connections != 1 || len(allowed) != 1 || allowed[0].Blocked {
		t.Fatalf("traffic = %+v / %+v", all, allowed)
	}
	first := must(s.BlockedConnections(ctx, "", PageRequest{Limit: 1}))(t)
	next := must(s.BlockedConnections(ctx, "", PageRequest{Limit: 1, Cursor: first.NextCursor}))(t)
	if first.Items[0].ServerID != b || next.Items[0].ServerID != a || next.NextCursor != "" {
		t.Fatalf("blocked = %+v %+v", first, next)
	}
	if got := must(s.BlockedConnections(ctx, a, PageRequest{}))(t); len(got.Items) != 1 || !got.Items[0].Blocked {
		t.Fatalf("server blocked = %+v", got)
	}

	// A scan replaces the oldest blocked rows and leaves allowed ones alone.
	must(s.core.w.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO traffic_observations SELECT 'f' || i, ?, 'x' || i, 'tcp', 1, 'ip', 1, 1, 1, 1000 + i FROM n`, maxBlockedPerServer-1, a))(t)
	ok(t, s.AddTraffic(ctx, a, []Traffic{obs("198.51.100.3", true)}))
	var blocked, oldest int
	ok(t, s.core.r.QueryRow(`SELECT COUNT(*), SUM(id = 'f1') FROM traffic_observations WHERE server_id = ? AND blocked = 1`, a).Scan(&blocked, &oldest))
	if blocked != maxBlockedPerServer || oldest != 0 || len(must(s.AllowedTrafficSince(ctx, a, time.Time{}))(t)) != 1 {
		t.Fatalf("blocked %d, oldest kept %d", blocked, oldest)
	}
}

func TestProbes(t *testing.T) {
	s, c := open(t)
	p := must(s.CreateProbe(ctx, Probe{Name: "site", Kind: "http", Address: "https://example.com"}))(t)
	_, err := s.CreateProbe(ctx, Probe{Name: "x", Kind: "icmp", Address: "a"})
	is(t, err, ErrInvalid)
	if got := must(s.Probes(ctx))(t); got[0].LastStatus != "" {
		t.Fatalf("unchecked = %+v", got)
	}
	for i := range probeHistory + 5 {
		c.advance(time.Minute)
		ok(t, s.RecordProbeResult(ctx, ProbeResult{ProbeID: p.ID, Up: i < probeHistory+4, Latency: 12 * time.Millisecond, Error: "x"}))
	}
	got := must(s.Probes(ctx))(t)[0]
	if got.LastStatus != ProbeDown || got.Last.Latency != 12*time.Millisecond || !got.Last.At.Equal(c.now()) {
		t.Fatalf("last = %+v", got)
	}
	if n := len(must(s.ProbeHistory(ctx, p.ID, time.Time{}))(t)); n != probeHistory {
		t.Fatalf("history = %d", n)
	}
	var stored int
	ok(t, s.metrics.r.QueryRow(`SELECT COUNT(*) FROM probe_history`).Scan(&stored))
	if stored != probeHistory {
		t.Fatalf("stored = %d", stored)
	}
	ok(t, s.DeleteProbe(ctx, p.ID))
	is(t, s.RecordProbeResult(ctx, ProbeResult{ProbeID: p.ID}), ErrNotFound)
}

func TestPendingAlerts(t *testing.T) {
	s, c := open(t)
	ch := AlertChannel{Channel: "telegram", LastSentAt: c.now(), LastError: "timed out", LastErrorAt: c.now(), TestFailed: true}
	ok(t, s.SaveAlertChannel(ctx, ch))
	ok(t, s.SaveAlertChannel(ctx, ch))
	if got := must(s.AlertChannels(ctx))(t); len(got) != 1 || got[0] != ch {
		t.Fatalf("channels = %+v", got)
	}

	pending := func(id string, at time.Time) alert.PendingAlert {
		return alert.PendingAlert{Message: alert.Message{ID: id, Severity: alert.Critical, Title: "trap /root/decoy",
			Body: strings.Repeat("<", 1500), Fields: []alert.Field{{Name: "n", Value: "v"}}, At: at},
			Key: []byte{1, 2}, QueuedAt: at}
	}
	second, first := pending("b", c.now().Add(time.Second)), pending("a", c.now())
	ok(t, s.SaveAlert(ctx, second))
	ok(t, s.SaveAlert(ctx, first))
	first.Delivered = []string{"slack"}
	ok(t, s.SaveAlert(ctx, first))
	is(t, s.SaveAlert(ctx, alert.PendingAlert{}), ErrInvalid)

	var stored []byte
	ok(t, s.core.r.QueryRow(`SELECT data FROM alerts_pending WHERE id = 'a'`).Scan(&stored))
	if bytes.Contains(stored, []byte("decoy")) {
		t.Error("alert stored in the clear")
	}

	ok(t, s.Close())
	s = must(Open(ctx, Options{Dir: s.dir, Cipher: testCipher(t), Now: c.now}))(t)
	defer s.Close()
	got := must(s.PendingAlerts(ctx))(t)
	if len(got) != 2 || !reflect.DeepEqual(got, []alert.PendingAlert{first, second}) {
		t.Fatalf("pending = %+v", got)
	}

	must(s.core.w.Exec(`UPDATE alerts_pending SET data = (SELECT data FROM alerts_pending WHERE id = 'a') WHERE id = 'b'`))(t)
	if got := must(s.PendingAlerts(ctx))(t); len(got) != 1 || got[0].Message.ID != "a" {
		t.Fatalf("damaged record held back the rest: %+v", got)
	}
	ok(t, s.DeleteAlert(ctx, "a"))
	_, err := s.PendingAlerts(ctx)
	is(t, err, ErrDecrypt)
	ok(t, s.DeleteAlert(ctx, "b"))
	ok(t, s.DeleteAlert(ctx, "b"))

	for i := range maxPendingAlerts {
		ok(t, s.SaveAlert(ctx, pending(fmt.Sprint(i), c.now())))
	}
	is(t, s.SaveAlert(ctx, pending("late", c.now())), ErrFull)
	ok(t, s.SaveAlert(ctx, pending("0", c.now())))
}

func TestCompleteDeployment(t *testing.T) {
	s, c := open(t)
	must(s.InsertEvents(ctx, []Event{
		{ID: "d", At: c.now(), Kind: core.EventDeploy, Attributes: map[string]string{"deployment_uuid": "u1"}},
		{ID: "n", At: c.now(), Kind: core.EventNote, Attributes: map[string]string{"deployment_uuid": "u1"}},
	}))(t)
	before := must(s.Event(ctx, "d"))(t)
	c.advance(time.Minute)
	ok(t, s.CompleteDeployment(ctx, "u1", map[string]string{"commit": "abc1234", "deployment_uuid": "u2", "other": "x"}))
	ok(t, s.CompleteDeployment(ctx, "u1", map[string]string{"commit": "fffffff", "commit_message": `fix "login"`}))
	got := must(s.Event(ctx, "d"))(t)
	want := map[string]string{"deployment_uuid": "u1", "commit": "abc1234", "commit_message": `fix "login"`}
	if !reflect.DeepEqual(got.Attributes, want) || !got.At.Equal(before.At) || !got.ReceivedAt.Equal(before.ReceivedAt) {
		t.Fatalf("event = %+v", got)
	}
	if n := must(s.Event(ctx, "n"))(t); len(n.Attributes) != 1 {
		t.Errorf("another kind changed: %+v", n.Attributes)
	}
	is(t, s.CompleteDeployment(ctx, "u2", want), ErrNotFound)
}
