package runtime

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/crowdsec"
	"warden/internal/agent/firewall"
	"warden/internal/agent/watch"
	"warden/internal/command"
	"warden/internal/core"
	"warden/internal/pki"
	"warden/internal/signer/sshprincipal"
)

const (
	rejected  = wardenv1.CommandResult_STATUS_REJECTED
	succeeded = wardenv1.CommandResult_STATUS_SUCCEEDED
	failed    = wardenv1.CommandResult_STATUS_FAILED
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		<-time.After(5 * time.Millisecond)
	}
}

func TestEnrollment(t *testing.T) {
	h := newHarness(t, false)
	opt := EnrollOptions{Hub: h.hub.enroll, Token: "token", StateDir: h.dir, SSHDir: h.sshDir}
	opt.Fingerprint = pki.Fingerprint(h.ca.Certificate())

	wrong := opt
	wrong.Fingerprint[0] ^= 1
	if _, _, err := Enroll(context.Background(), wrong); err == nil {
		t.Fatal("enrolled with a wrong fingerprint")
	}
	bad := opt
	bad.Token = "nonsense"
	if _, _, err := Enroll(context.Background(), bad); err == nil {
		t.Fatal("enrolled with a wrong token")
	}
	if _, err := New(h.config(), Deps{}); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("New before enrollment: %v", err)
	}

	id, already, err := Enroll(context.Background(), opt)
	if err != nil || already || id != testServer {
		t.Fatalf("Enroll = %q, %v, %v", id, already, err)
	}
	// Again, with a token that would be refused: it must not be used.
	id, already, err = Enroll(context.Background(), bad)
	if err != nil || !already || id != testServer {
		t.Fatalf("second Enroll = %q, %v, %v", id, already, err)
	}
	err = filepath.WalkDir(h.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := os.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %o", p, info.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.sshDir, "ca.pub")); err != nil {
		t.Errorf("SSH CA not installed: %v", err)
	}
	var out strings.Builder
	if err := WriteStatus(&out, h.dir); err != nil || !strings.Contains(out.String(), testServer) || strings.Contains(out.String(), "PRIVATE") {
		t.Errorf("status: %q %v", out.String(), err)
	}
}

func TestParseFingerprint(t *testing.T) {
	for _, s := range []string{"", "ab", "zz", strings.Repeat("0", 66)} {
		if _, err := ParseFingerprint(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestCommandRefusals(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	fw, rsp := &fakeFirewall{}, &fakeResponder{}
	h.start(h.config(), Deps{Firewall: fw, Responder: rsp})

	id, first := h.command(h.keys.auto, freeze)
	h.hub.push(first)
	if r := h.hub.result(id, 1); r.Status != succeeded {
		t.Fatalf("freeze: %v %s", r.Status, r.Error)
	}
	// A repeat gets the same answer and is not run again.
	h.hub.push(first)
	if r := h.hub.result(id, 2); r.Status != succeeded || rsp.count() != 1 {
		t.Fatalf("replay: %v, ran %d times", r.Status, rsp.count())
	}

	stranger := newKeys(t, "-x")
	edited := func(edit func(*wardenv1.Command)) func() (string, *wardenv1.SignedCommand) {
		return func() (string, *wardenv1.SignedCommand) {
			return h.command(h.keys.auto, func(c *wardenv1.Command) { freeze(c); edit(c) })
		}
	}
	tests := []struct {
		name string
		make func() (string, *wardenv1.SignedCommand)
		want string
	}{
		{"reordered", edited(func(c *wardenv1.Command) { c.Sequence = 1 }), "sequence already used"},
		{"expired", edited(func(c *wardenv1.Command) {
			c.IssuedAt, c.ExpiresAt = timestamppb.New(time.Now().Add(-2*time.Hour)), timestamppb.New(time.Now().Add(-time.Hour))
		}), "outside its validity period"},
		{"wrong server", edited(func(c *wardenv1.Command) { c.ServerId = "srv_other" }), "addressed to another server"},
		{"wrong class", func() (string, *wardenv1.SignedCommand) { return h.command(h.keys.auto, apply(1)) }, "the key may not sign this command"},
		{"other term", edited(func(c *wardenv1.Command) { c.Term = 7 }), "stale leadership term"},
		{"unknown key", func() (string, *wardenv1.SignedCommand) { return h.command(stranger.auto, freeze) }, "unknown signing key"},
		{"bad signature", func() (string, *wardenv1.SignedCommand) {
			id, s := h.command(h.keys.auto, freeze)
			s.Signature[0] ^= 1
			return id, s
		}, "invalid signature"},
	}
	for _, tt := range tests {
		id, signed := tt.make()
		h.hub.push(signed)
		r := h.hub.result(id, 1)
		if r.Status != rejected || r.Error != tt.want {
			t.Errorf("%s: got %v %q", tt.name, r.Status, r.Error)
		}
		if rsp.count() != 1 || fw.called("apply") != 0 {
			t.Errorf("%s: it was carried out", tt.name)
		}
	}
	h.hub.eventKind(core.EventCommandRejected)
}

func TestPanickingHandlerIsContained(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	h.start(h.config(), Deps{Responder: &fakeResponder{panics: true}})
	id, signed := h.command(h.keys.auto, freeze)
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != failed {
		t.Fatalf("got %v", r.Status)
	}
}

func TestCrashBetweenPersistAndExecute(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	a, err := New(h.config(), Deps{})
	if err != nil {
		t.Fatal(err)
	}
	// What the worker does up to the moment it would execute.
	id, signed := h.command(h.keys.auto, freeze)
	a.journal.begin(id, "freeze_workload")
	if _, err := a.verifier.Verify(signed); err != nil {
		t.Fatal(err)
	}
	_ = a.spool.Close()

	rsp := &fakeResponder{}
	h.start(h.config(), Deps{Responder: rsp})
	if r := h.hub.result(id, 1); r.Status != failed || r.Error != "interrupted by an agent restart" {
		t.Fatalf("got %v %q", r.Status, r.Error)
	}
	h.hub.push(signed)
	if r := h.hub.result(id, 2); r.Status != failed {
		t.Fatalf("resent: %v", r.Status)
	}
	if rsp.count() != 0 {
		t.Fatal("the interrupted command was executed")
	}
}

func TestHubGoneAndBack(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	a := h.start(h.config(), Deps{})
	// Straight into the queue: the emitter's rate limit is not under test.
	emit := func(n int, subject string) {
		for i := range n {
			a.enqueueEvent(&wardenv1.Event{Id: subject + strconv.Itoa(i), Kind: core.EventNote})
		}
	}
	emit(5, "before")
	h.hub.wait("five events", func() bool { return len(h.hub.events) == 5 })
	// Acknowledged means gone from the spool.
	waitFor(t, "an empty spool", func() bool { return a.spool.Stats().Records == 0 })

	h.hub.stop()
	emit(300, "down")
	h.hub.restart()
	waitFor(t, "a spool to drain", func() bool { return a.spool.Stats().Records == 0 })
	h.hub.mu.Lock()
	n := len(h.hub.events)
	h.hub.mu.Unlock()
	if n != 305 {
		t.Fatalf("received %d events, spool %+v", n, a.spool.Stats())
	}
	waitFor(t, "an empty spool", func() bool { return a.spool.Stats().Records == 0 })
	h.hub.mu.Lock()
	defer h.hub.mu.Unlock()
	for id, n := range h.hub.events {
		if n != 1 {
			t.Errorf("event %s received %d times", id, n)
		}
	}
}

func TestAlertsSurviveAFullDisk(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	cfg := h.config()
	cfg.Spool = freeDisk(0)
	a := h.start(cfg, Deps{})
	for id, severity := range map[string]wardenv1.Severity{
		"note": wardenv1.Severity_SEVERITY_INFO, "high": wardenv1.Severity_SEVERITY_HIGH,
		"critical": wardenv1.Severity_SEVERITY_CRITICAL,
	} {
		a.enqueueEvent(&wardenv1.Event{Id: id, Kind: core.EventNote, Severity: severity})
	}
	h.hub.wait("both alerts", func() bool { return h.hub.events["high"] == 1 && h.hub.events["critical"] == 1 })
	h.hub.mu.Lock()
	defer h.hub.mu.Unlock()
	h.hub.mu.Unlock()
	h.hub.find("the spool reported as dropping", func(m *wardenv1.AgentMessage) bool {
		return slices.ContainsFunc(m.GetHeartbeat().GetModules(), func(s *wardenv1.ModuleStatus) bool {
			return s.Name == "spool" && !s.Healthy && strings.Contains(s.Detail, "1 lost")
		})
	})
	h.hub.mu.Lock()
	if h.hub.events["note"] != 0 {
		t.Error("an ordinary event was written to a full disk")
	}
}

func TestUnacknowledgedEventsAreKept(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	h.hub.noAck = true
	a := h.start(h.config(), Deps{})
	a.Emit(&wardenv1.Event{Id: "e1", Kind: core.EventNote})
	h.hub.wait("the event", func() bool { return h.hub.events["e1"] == 1 })
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	h.hub.mu.Lock()
	h.hub.noAck = false
	h.hub.mu.Unlock()
	h.start(h.config(), Deps{})
	h.hub.wait("the event again", func() bool { return h.hub.events["e1"] == 2 })
}

func TestModuleFailures(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	alive := make(chan struct{})
	h.start(h.config(), Deps{},
		Module{Name: "bad", Run: func(context.Context) error { panic("boom") }},
		Module{Name: "good", Run: func(ctx context.Context) error { close(alive); <-ctx.Done(); return nil }},
	)
	<-alive
	h.hub.eventKind(core.EventAgentModuleFailed)
	h.hub.find("a heartbeat with the module disabled", func(m *wardenv1.AgentMessage) bool {
		healthy := map[string]bool{}
		disabled := false
		for _, s := range m.GetHeartbeat().GetModules() {
			healthy[s.Name] = s.Healthy
			disabled = disabled || s.Name == "bad" && strings.HasPrefix(s.Detail, "disabled")
		}
		return disabled && healthy["good"]
	})
}

func TestSafeMode(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	now := time.Now()
	for i := range 4 { // three of them never said goodbye
		if _, err := recordStart(h.dir, now.Add(time.Duration(i-5)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	started := make(chan string, 2)
	module := func(name string, essential bool) Module {
		return Module{Name: name, Essential: essential, Run: func(ctx context.Context) error { started <- name; <-ctx.Done(); return nil }}
	}
	fw, rsp := &fakeFirewall{}, &fakeResponder{}
	a := h.start(h.config(), Deps{Firewall: fw, Responder: rsp}, module("watcher", false), module("firewall", true))
	h.hub.find("hello", func(m *wardenv1.AgentMessage) bool { return m.GetHello().GetSafeMode() })
	h.hub.eventKind(core.EventAgentSafeMode)
	if got := <-started; got != "firewall" || !a.SafeMode() {
		t.Fatalf("started %q", got)
	}
	h.hub.find("a state report", func(m *wardenv1.AgentMessage) bool { return m.GetState() != nil })
	id, signed := h.command(h.keys.auto, freeze)
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != rejected || r.Error != "the agent is in safe mode" {
		t.Fatalf("got %v %q", r.Status, r.Error)
	}
	id, signed = h.command(h.keys.approve, apply(1))
	h.hub.push(signed)
	r := h.hub.result(id, 1)
	// The person asked to confirm is told what nobody tested.
	if !strings.Contains(string(r.Output), `"not_checked":"no connection from outside was tried`) {
		t.Errorf("apply reported %s", r.Output)
	}
	if rsp.count() != 0 || fw.called("apply") != 1 || len(started) != 0 {
		t.Fatal("safe mode ran the wrong things")
	}

	// Whatever a crash left done to the server can still be undone.
	ref := &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_ContainerId{ContainerId: "c1"}}
	for name, tc := range map[string]struct {
		signer *command.Signer
		edit   func(*wardenv1.Command)
	}{
		"unfreeze": {h.keys.approve, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UnfreezeWorkload{UnfreezeWorkload: &wardenv1.UnfreezeWorkload{Workload: ref}}
		}},
		"unban": {h.keys.auto, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_SyncBans{SyncBans: &wardenv1.SyncBans{RemoveCidrs: []string{"203.0.113.7/32"}}}
		}},
		"release": {h.keys.approve, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_ReleaseIsolation{ReleaseIsolation: &wardenv1.ReleaseIsolation{}}
		}},
		"release a peer": {h.keys.approve, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_ReleaseIsolatedPeer{ReleaseIsolatedPeer: &wardenv1.ReleaseIsolatedPeer{ServerId: "srv_x"}}
		}},
	} {
		id, signed = h.command(tc.signer, tc.edit)
		h.hub.push(signed)
		if r := h.hub.result(id, 1); r.Status != succeeded {
			t.Errorf("%s: %v %q", name, r.Status, r.Error)
		}
	}
}

func TestCrashCounting(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i := range 3 {
		if safe, _ := recordStart(dir, now.Add(time.Duration(i)*time.Minute)); safe {
			t.Fatalf("safe mode at start %d", i+1)
		}
	}
	if safe, _ := recordStart(dir, now.Add(3*time.Minute)); !safe {
		t.Fatal("three crashes did not start safe mode")
	}
	if safe, _ := recordStart(dir, now.Add(time.Hour)); safe {
		t.Fatal("old crashes still count")
	}
	if err := recordStop(dir); err != nil {
		t.Fatal(err)
	}
	if safe, _ := recordStart(dir, now.Add(time.Hour+time.Second)); safe {
		t.Fatal("a clean stop counted as a crash")
	}
}

func TestLeadership(t *testing.T) {
	h := newHarness(t, true)
	h.enroll()
	rsp := &fakeResponder{}
	a := h.start(h.config(), Deps{Responder: rsp})
	h.hub.connected()
	h.standby.connected()

	// The standby may not command, whatever it signs.
	id, signed := h.command(h.other.auto, freeze)
	h.standby.push(signed)
	if r := h.standby.result(id, 1); r.Error != "this hub is not the leader" {
		t.Fatalf("standby: %v %q", r.Status, r.Error)
	}
	// Leadership needs an approving key and a higher term.
	lead := func(term uint64) func(*wardenv1.Command) {
		return func(c *wardenv1.Command) {
			c.Term = term
			c.Body = &wardenv1.Command_AssumeLeadership{AssumeLeadership: &wardenv1.AssumeLeadership{Term: term}}
		}
	}
	id, signed = h.command(h.other.auto, lead(1))
	h.standby.push(signed)
	if r := h.standby.result(id, 1); r.Status != rejected {
		t.Errorf("automatic key took leadership: %v", r.Status)
	}
	id, signed = h.command(h.other.approve, lead(0))
	h.standby.push(signed)
	if r := h.standby.result(id, 1); r.Status != rejected {
		t.Errorf("same term took leadership: %v", r.Status)
	}

	// Nor does a takeover that is refused let through what follows it.
	id, signed = h.command(h.other.approve, lead(0))
	next, following := h.command(h.other.auto, freeze)
	h.standby.push(signed)
	h.standby.push(following)
	if r := h.standby.result(id, 1); r.Status != rejected {
		t.Errorf("same term took leadership: %v", r.Status)
	}
	if r := h.standby.result(next, 1); r.Error != "this hub is not the leader" {
		t.Errorf("behind a refused takeover: %v %q", r.Status, r.Error)
	}

	h.hub.stop()
	a.Emit(&wardenv1.Event{Id: "critical", Kind: core.EventTrapTouched, Severity: wardenv1.Severity_SEVERITY_CRITICAL})
	h.standby.wait("the critical event", func() bool { return h.standby.events["critical"] > 0 })
	if a.spool.Stats().Records == 0 {
		t.Fatal("an acknowledgement from the standby removed an event")
	}

	// What the new leader sends right behind the takeover is not refused.
	id, signed = h.command(h.other.approve, lead(2))
	next, following = h.command(h.other.auto, func(c *wardenv1.Command) { freeze(c); c.Term = 2 })
	h.standby.push(signed)
	h.standby.push(following)
	if r := h.standby.result(id, 1); r.Status != succeeded {
		t.Fatalf("assume leadership: %v %q", r.Status, r.Error)
	}
	if r := h.standby.result(next, 1); r.Status != succeeded || rsp.count() != 1 {
		t.Fatalf("the command behind the takeover: %v %q", r.Status, r.Error)
	}
	waitFor(t, "the spool to drain to the new leader", func() bool { return a.spool.Stats().Records == 0 })

	h.hub.restart()
	h.hub.connected()
	id, signed = h.command(h.keys.auto, freeze) // term 0, from the old leader
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != rejected {
		t.Fatalf("the old hub still commands: %v", r.Status)
	}
	if rsp.count() != 1 {
		t.Fatal("something ran")
	}
}

func TestApplyIsConfirmedOverANewConnection(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	fw := &fakeFirewall{deadline: time.Minute}
	h.start(h.config(), Deps{Firewall: fw})
	h.hub.connected()
	id, signed := h.command(h.keys.approve, apply(3))
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION {
		t.Fatalf("apply: %v %q", r.Status, r.Error)
	}
	h.hub.mu.Lock()
	streams := h.hub.streams
	h.hub.mu.Unlock()
	if streams < 2 {
		t.Fatal("the result did not arrive over a new connection")
	}
	id, signed = h.command(h.keys.auto, func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_ConfirmFirewall{ConfirmFirewall: &wardenv1.ConfirmFirewall{Revision: 3}}
	})
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != succeeded {
		t.Fatalf("confirm: %v %q", r.Status, r.Error)
	}
}

func TestUnconfirmedApplyIsReportedRolledBack(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	fw := &fakeFirewall{}
	h.start(h.config(), Deps{Firewall: fw})
	id, signed := h.command(h.keys.approve, apply(3))
	h.hub.push(signed)
	h.hub.result(id, 1)
	fw.expire()
	h.hub.find("the rollback", func(m *wardenv1.AgentMessage) bool {
		r := m.GetCommandResult()
		return r.GetCommandId() == id && r.GetStatus() == wardenv1.CommandResult_STATUS_ROLLED_BACK
	})
}

func TestBans(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	fw := &fakeFirewall{}
	a := h.start(h.config(), Deps{Firewall: fw})
	until := timestamppb.New(time.Now().Add(time.Hour))
	ban := func(cidr string) *wardenv1.Ban {
		return &wardenv1.Ban{Cidr: cidr, ExpiresAt: until, Origin: "crowdsec"}
	}

	local := crowdsec.Update{Full: true,
		Add:       []*wardenv1.Ban{ban("203.0.113.7/32"), ban("10.0.0.5/32"), ban("127.0.0.1"), ban("0.0.0.0/0")},
		Community: []*wardenv1.Ban{ban("198.51.100.9/32")},
	}
	if err := a.bans.fromCrowdSec(context.Background(), local); err != nil {
		t.Fatal(err)
	}
	if got := fw.banned(); len(got) != 2 || !got["203.0.113.7/32"] || !got["198.51.100.9/32"] {
		t.Fatalf("banned %v", got)
	}
	h.hub.find("the local ban alone", func(m *wardenv1.AgentMessage) bool {
		b := m.GetBans().GetBans()
		return len(b) == 1 && b[0].Cidr == "203.0.113.7/32"
	})

	sync := func(replace bool, cidrs ...string) func(*wardenv1.Command) {
		return func(c *wardenv1.Command) {
			s := &wardenv1.SyncBans{ReplaceAll: replace}
			for _, x := range cidrs {
				s.Add = append(s.Add, ban(x))
			}
			c.Body = &wardenv1.Command_SyncBans{SyncBans: s}
		}
	}
	id, signed := h.command(h.keys.auto, sync(true, "192.0.2.1/32", "192.168.1.1/32"))
	h.hub.push(signed)
	h.hub.result(id, 1)
	if got := fw.banned(); got["192.168.1.1/32"] || !got["192.0.2.1/32"] || !got["203.0.113.7/32"] {
		t.Fatalf("after an automatic command: %v", got)
	}
	id, signed = h.command(h.keys.approve, sync(false, "192.168.1.1/32"))
	h.hub.push(signed)
	h.hub.result(id, 1)
	if !fw.banned()["192.168.1.1/32"] {
		t.Fatal("an approved ban of a private address was refused")
	}
	// CrowdSec lifting its ban leaves the hub's alone.
	if err := a.bans.fromCrowdSec(context.Background(), crowdsec.Update{Remove: []string{"203.0.113.7/32", "192.0.2.1/32"}}); err != nil {
		t.Fatal(err)
	}
	if got := fw.banned(); got["203.0.113.7/32"] || !got["192.0.2.1/32"] {
		t.Fatalf("after CrowdSec removals: %v", got)
	}
}

func TestUpdateTrust(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	h.start(h.config(), Deps{Responder: &fakeResponder{}})
	revoke := func(ids ...string) func(*wardenv1.Command) {
		return func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdateTrust{UpdateTrust: &wardenv1.UpdateTrust{RevokedKeyIds: ids}}
		}
	}
	id, signed := h.command(h.keys.approve, revoke("approver"))
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != failed {
		t.Fatalf("revoked the last approving key: %v", r.Status)
	}
	id, signed = h.command(h.keys.approve, revoke("hub"))
	h.hub.push(signed)
	h.hub.result(id, 1)
	id, signed = h.command(h.keys.auto, freeze)
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Error != "unknown signing key" {
		t.Fatalf("got %v %q", r.Status, r.Error)
	}
	saved, err := loadIdentity(h.dir)
	if err != nil || len(saved.trust.Keys) != 1 {
		t.Fatalf("stored bundle: %v", err)
	}
}

func mustIdentity(t *testing.T, dir string) *identity {
	t.Helper()
	id, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCertificateRenewal(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	_, before, trusted := mustIdentity(t, h.dir).credentials()
	cfg := h.config()
	cfg.Now = func() time.Time { return time.Now().Add(11 * 24 * time.Hour) }
	h.start(cfg, Deps{})
	h.hub.wait("a renewal", func() bool { return h.hub.renews > 0 })
	waitFor(t, "the new certificate on disk", func() bool {
		_, leaf, _ := mustIdentity(t, h.dir).credentials()
		return leaf.SerialNumber.Cmp(before.SerialNumber) != 0
	})
	// A renewal changes who the agent is, never whom it trusts.
	if _, _, after := mustIdentity(t, h.dir).credentials(); !slices.EqualFunc(trusted, after, (*x509.Certificate).Equal) {
		t.Fatal("the renewal changed the trusted CAs")
	}
}

// echoSSHD stands in for sshd on the loopback address.
func echoSSHD(t *testing.T) uint16 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func openTunnel(id string) func(*wardenv1.Command) {
	return func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_OpenSshTunnel{OpenSshTunnel: &wardenv1.OpenSshTunnel{TunnelId: id}}
	}
}

func TestTunnelLimits(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	port := echoSSHD(t)
	h.hub.tunnel = func(_ context.Context, s *connect.BidiStream[wardenv1.TunnelFrame, wardenv1.TunnelFrame]) error {
		first, err := s.Receive()
		if err != nil {
			return err
		}
		if first.TunnelId == "idle" {
			_, err := s.Receive()
			return err
		}
		chunk := []byte("ping")
		if first.TunnelId == "flood" {
			chunk = make([]byte, 4<<10)
		}
		for {
			if err := s.Send(&wardenv1.TunnelFrame{Data: chunk}); err != nil {
				return nil
			}
			for got := 0; got < len(chunk); {
				f, err := s.Receive()
				if err != nil || f.Close {
					return nil
				}
				got += len(f.Data)
			}
			if first.TunnelId == "busy" {
				<-time.After(10 * time.Millisecond)
			}
		}
	}
	cfg := h.config()
	cfg.Timing.TunnelMax = 1
	cfg.Timing.TunnelBytes = 64 << 10
	cfg.Timing.TunnelIdle = 300 * time.Millisecond
	cfg.Timing.TunnelTotal = 800 * time.Millisecond
	a := h.start(cfg, Deps{SSHListen: listenOn(port)})

	run := func(tunnel string) *wardenv1.CommandResult {
		id, signed := h.command(h.keys.approve, openTunnel(tunnel))
		h.hub.push(signed)
		return h.hub.result(id, 1)
	}
	free := func() {
		waitFor(t, "the tunnel to close", func() bool {
			a.tunnels.mu.Lock()
			defer a.tunnels.mu.Unlock()
			return a.tunnels.active == 0
		})
	}
	if r := run("../x"); r.Status != failed {
		t.Fatal("accepted a bad tunnel ID")
	}
	if r := run("idle"); r.Status != succeeded {
		t.Fatalf("open: %q", r.Error)
	}
	if r := run("second"); r.Status != failed || r.Error != "too many tunnels are open" {
		t.Fatalf("second: %v %q", r.Status, r.Error)
	}
	free() // by the idle limit
	if r := run("idle"); r.Status != failed || r.Error != "this tunnel has already been used" {
		t.Fatalf("reuse: %v %q", r.Status, r.Error)
	}
	if r := run("flood"); r.Status != succeeded {
		t.Fatalf("flood: %q", r.Error)
	}
	free()
	if r := run("busy"); r.Status != succeeded {
		t.Fatalf("busy: %q", r.Error)
	}
	free() // by the total limit, though never idle
	for _, want := range []string{"byte limit", "time limit", "idle"} {
		h.hub.find("a tunnel record with "+want, func(m *wardenv1.AgentMessage) bool {
			for _, e := range m.GetEvents().GetEvents() {
				if e.Attributes["limit"] == want {
					return true
				}
			}
			return false
		})
	}
}

func TestInstallPrincipal(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	a, err := New(h.config(), Deps{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.sshDir, "principals", "deploy")
	if err := a.installPrincipal("deploy"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("wrote principals on a server without the terminal feature")
	}
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.installPrincipal("deploy"); err != nil {
		t.Fatal(err)
	}
	_, want, _ := sshprincipal.File(testServer, "deploy")
	if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
		t.Fatalf("principals: %q %v", got, err)
	}
	for _, user := range []string{"", "../etc", "a:b"} {
		if err := a.installPrincipal(user); err == nil {
			t.Errorf("accepted user %q", user)
		}
	}
}

func TestShutdownLeaksNothing(t *testing.T) {
	h := newHarness(t, true)
	h.enroll()
	h.hub.tunnel = func(_ context.Context, s *connect.BidiStream[wardenv1.TunnelFrame, wardenv1.TunnelFrame]) error {
		for {
			if _, err := s.Receive(); err != nil {
				return nil
			}
		}
	}
	port := echoSSHD(t)
	before := goroutines()
	fw := &fakeFirewall{}
	a := h.start(h.config(), Deps{Firewall: fw, SSHListen: listenOn(port)},
		Module{Name: "m", Run: func(ctx context.Context) error { <-ctx.Done(); return nil }})
	h.hub.connected()
	h.standby.connected()
	id, signed := h.command(h.keys.approve, openTunnel("t1"))
	h.hub.push(signed)
	h.hub.result(id, 1)
	start := time.Now()
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("stopping took %v", d)
	}
	if fw.called("rollback") != 0 {
		t.Error("stopping touched the firewall")
	}
	waitFor(t, "goroutines to end", func() bool { return goroutines() <= before })
}

func TestNotifyAndWatchdog(t *testing.T) {
	dir, err := os.MkdirTemp("", "n")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	h := newHarness(t, false)
	h.enroll()
	h.hub.stop() // neither may depend on the hub
	cfg := h.config()
	cfg.NotifySocket, cfg.Watchdog = socket, 10*time.Millisecond
	a := h.start(cfg, Deps{})
	seen := map[string]bool{}
	buf := make([]byte, 64)
	_ = l.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !seen["READY=1"] || !seen["WATCHDOG=1"] {
		n, err := l.Read(buf)
		if err != nil {
			t.Fatalf("saw %v: %v", seen, err)
		}
		seen[string(buf[:n])] = true
	}
	a.pulse.beat("stuck", -time.Second)
	if a.pulse.stalled() != "stuck" {
		t.Fatal("a stalled loop is not noticed")
	}
}

func TestOwnWrites(t *testing.T) {
	o := NewOwnWrites(t.TempDir())
	const path = "/etc/ssh/warden/principals/root"
	if err := o.Wrote(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	passed := 0
	emit := o.filter(func(*wardenv1.Event) { passed++ })
	ev := func(kind, sum, mode string) *wardenv1.Event {
		return &wardenv1.Event{Kind: kind, Attributes: map[string]string{core.AttrPath: path, core.AttrSHA256: sum, watch.AttrMode: mode}}
	}
	const x = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
	emit(ev(core.EventFileCreated, x, "644"))
	if passed != 0 {
		t.Fatal("the agent's own write was reported")
	}
	emit(ev(core.EventFileChanged, "00", "644"))
	emit(ev(core.EventFileChanged, x, "666"))
	emit(ev(core.EventFileDeleted, "", "644"))
	if passed != 3 {
		t.Fatalf("changes by others reported %d times, want 3", passed)
	}
}

func TestDiskBaseline(t *testing.T) {
	b, err := newDiskBaseline(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, found, err := b.Load(ctx, "files"); found || err != nil {
		t.Fatal(found, err)
	}
	if err := b.Save(ctx, "files", map[string]string{"a": "b"}); err != nil {
		t.Fatal(err)
	}
	m, found, err := b.Load(ctx, "files")
	if !found || err != nil || m["a"] != "b" {
		t.Fatal(m, found, err)
	}
	if err := b.Save(ctx, "../x", nil); err == nil {
		t.Fatal("accepted a path as a name")
	}
}

func TestHubOrigin(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	a, err := New(h.config(), Deps{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://127.0.0.1/x", "https://example.com/x", "https://127.0.0.1:9/x", "https://u@127.0.0.1/x", "file:///etc/passwd"} {
		if _, _, err := a.hubOrigin(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, exact, err := a.hubOrigin("https://" + h.hub.addr + "/release/x"); err != nil || !exact {
		t.Error(err)
	}
	if _, exact, err := a.hubOrigin("https://127.0.0.1/release/x"); err != nil || exact {
		t.Error(err)
	}
}

func listenOn(port uint16) func(context.Context) []netip.AddrPort {
	return func(context.Context) []netip.AddrPort {
		return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), port)}
	}
}

func TestApprovedTunnelWritesThePrincipalsFile(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	h.hub.tunnel = func(_ context.Context, s *connect.BidiStream[wardenv1.TunnelFrame, wardenv1.TunnelFrame]) error {
		for {
			if _, err := s.Receive(); err != nil {
				return nil
			}
		}
	}
	dir := filepath.Join(h.sshDir, "principals")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.start(h.config(), Deps{SSHListen: listenOn(echoSSHD(t))})
	open := func(tunnel, user string) *wardenv1.CommandResult {
		id, signed := h.command(h.keys.approve, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_OpenSshTunnel{OpenSshTunnel: &wardenv1.OpenSshTunnel{TunnelId: tunnel, User: user}}
		})
		h.hub.push(signed)
		return h.hub.result(id, 1)
	}
	if r := open("t1", "../root"); r.Status != failed {
		t.Fatalf("bad user: %v", r.Status)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("something was written for a bad user")
	}
	if r := open("t2", "deploy"); r.Status != succeeded {
		t.Fatalf("open: %q", r.Error)
	}
	_, want, _ := sshprincipal.File(testServer, "deploy")
	got, err := os.ReadFile(filepath.Join(dir, "deploy"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("principals: %q %v", got, err)
	}
}

func TestFreezeCarriesWhoApprovedIt(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	rsp := &fakeResponder{}
	h.start(h.config(), Deps{Responder: rsp})
	for _, signer := range []*command.Signer{h.keys.auto, h.keys.approve} {
		id, signed := h.command(signer, freeze)
		h.hub.push(signed)
		h.hub.result(id, 1)
	}
	rsp.mu.Lock()
	defer rsp.mu.Unlock()
	want := []wardenv1.CommandClass{wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC, wardenv1.CommandClass_COMMAND_CLASS_APPROVED}
	if !slices.Equal(rsp.classes, want) {
		t.Fatalf("classes %v", rsp.classes)
	}
}

func TestBansCarryTheAuthorityOfTheirKey(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	fw := &fakeFirewall{}
	a := h.start(h.config(), Deps{Firewall: fw})
	until := timestamppb.New(time.Now().Add(time.Hour))
	sync := func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_SyncBans{SyncBans: &wardenv1.SyncBans{ReplaceAll: true,
			Add: []*wardenv1.Ban{{Cidr: "192.0.2.1/32", ExpiresAt: until}}, RemoveCidrs: []string{"192.0.2.2/32"}}}
	}
	run := func(signer *command.Signer) (*wardenv1.CommandResult, []firewall.BanSource) {
		id, signed := h.command(signer, sync)
		h.hub.push(signed)
		r := h.hub.result(id, 1)
		fw.mu.Lock()
		defer fw.mu.Unlock()
		got := fw.sources
		fw.sources = nil
		return r, got
	}

	if _, got := run(h.keys.auto); !slices.Equal(got, []firewall.BanSource{firewall.BanAutomatic}) {
		t.Errorf("an automatic command acted as %v", got)
	}
	if _, got := run(h.keys.approve); !slices.Equal(got, []firewall.BanSource{firewall.BanApproved}) {
		t.Errorf("an approved command acted as %v", got)
	}
	local := crowdsec.Update{Add: []*wardenv1.Ban{{Cidr: "203.0.113.7/32", ExpiresAt: until}}, Remove: []string{"203.0.113.8/32"}}
	if err := a.bans.fromCrowdSec(context.Background(), local); err != nil {
		t.Fatal(err)
	}
	fw.mu.Lock()
	got := fw.sources
	fw.sources = nil
	fw.mu.Unlock()
	if !slices.Equal(got, []firewall.BanSource{firewall.BanLocal}) {
		t.Errorf("CrowdSec acted as %v", got)
	}
	// A replace_all must not hand CrowdSec's bans the command's authority.
	for _, signer := range []*command.Signer{h.keys.auto, h.keys.approve} {
		if _, got := run(signer); len(got) != 2 || got[1] != firewall.BanLocal {
			t.Errorf("sources %v", got)
		}
	}

	fw.mu.Lock()
	fw.result = &firewall.BanResult{OverBudget: 7, ReportOverBudget: true, KeptApproved: 2}
	fw.mu.Unlock()
	r, _ := run(h.keys.auto)
	if !strings.Contains(string(r.Output), `"over_budget":7,"kept_approved":2`) {
		t.Errorf("result %s", r.Output)
	}
	h.hub.find("the ban limit event", func(m *wardenv1.AgentMessage) bool {
		for _, ev := range m.GetEvents().GetEvents() {
			if ev.GetAttributes()["action"] == "ban_limit" {
				return ev.GetSeverity() == wardenv1.Severity_SEVERITY_HIGH && ev.GetAttributes()["refused"] == "7"
			}
		}
		return false
	})
}
