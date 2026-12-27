package runtime

import (
	"context"
	"crypto/x509"
	"io"
	"log"
	"log/slog"
	"os"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/agent/respond"
)

type x509Cert = x509.Certificate

func discardLog() *log.Logger { return log.New(io.Discard, "", 0) }

type fakeFirewall struct {
	sources  []firewall.BanSource
	result   *firewall.BanResult
	mu       sync.Mutex
	calls    []string
	bans     map[string]*wardenv1.Ban
	status   firewall.Status
	deadline time.Duration
}

func (f *fakeFirewall) call(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeFirewall) called(s string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == s {
			n++
		}
	}
	return n
}

func (f *fakeFirewall) Reconcile(context.Context) error { f.call("reconcile"); return nil }

func (f *fakeFirewall) Apply(_ context.Context, c *wardenv1.ApplyFirewall) (time.Time, error) {
	f.call("apply")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = firewall.Status{Firewall: c.Spec, Pending: true, Deadline: time.Now().Add(f.deadline)}
	return f.status.Deadline, nil
}

func (f *fakeFirewall) Confirm(context.Context, uint64) error {
	f.call("confirm")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status.Pending = false
	return nil
}

func (f *fakeFirewall) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = firewall.Status{}
}

func (f *fakeFirewall) Rollback(context.Context, uint64) error { f.call("rollback"); return nil }

func (f *fakeFirewall) SyncBansFrom(_ context.Context, src firewall.BanSource, c *wardenv1.SyncBans) (firewall.BanResult, error) {
	f.call("bans")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sources = append(f.sources, src)
	if f.result != nil {
		return *f.result, nil
	}
	if f.bans == nil || c.ReplaceAll {
		f.bans = map[string]*wardenv1.Ban{}
	}
	for _, s := range c.RemoveCidrs {
		for k := range f.bans {
			a, _ := banPrefix(k)
			b, _ := banPrefix(s)
			if a == b {
				delete(f.bans, k)
			}
		}
	}
	for _, b := range c.Add {
		f.bans[b.Cidr] = b
	}
	return firewall.BanResult{Total: len(f.bans)}, nil
}

func (f *fakeFirewall) banned() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for k := range f.bans {
		out[k] = true
	}
	return out
}

func (f *fakeFirewall) Bans(context.Context) ([]*wardenv1.Ban, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*wardenv1.Ban
	for _, b := range f.bans {
		out = append(out, b)
	}
	return out, nil
}

func (f *fakeFirewall) SyncAllowlist(context.Context, *wardenv1.SyncAllowlist) error { return nil }

func (f *fakeFirewall) Isolate(context.Context, *wardenv1.IsolateServer) error {
	f.call("isolate")
	return nil
}

func (f *fakeFirewall) Release(context.Context) error { return nil }

func (f *fakeFirewall) BlockPeer(context.Context, *wardenv1.BlockIsolatedPeer) error { return nil }

func (f *fakeFirewall) ReleasePeer(context.Context, *wardenv1.ReleaseIsolatedPeer) error { return nil }

func (f *fakeFirewall) Status(context.Context) (firewall.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

type fakeResponder struct {
	mu      sync.Mutex
	freezes int
	classes []wardenv1.CommandClass
	panics  bool
}

func (r *fakeResponder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.freezes
}

func (r *fakeResponder) Freeze(_ context.Context, _ *wardenv1.WorkloadRef, class wardenv1.CommandClass) (respond.Method, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.freezes++
	r.classes = append(r.classes, class)
	if r.panics {
		panic("responder")
	}
	return respond.MethodSigstop, nil
}

func (r *fakeResponder) Unfreeze(context.Context, *wardenv1.WorkloadRef) error { return nil }
func (r *fakeResponder) Kill(context.Context, *wardenv1.ProcessRef) error      { return nil }
func (r *fakeResponder) RestartUnit(context.Context, string) error             { return nil }
func (r *fakeResponder) Snapshot(context.Context) ([]byte, error)              { return []byte(`{}`), nil }

func testLogger() *slog.Logger {
	if os.Getenv("WARDEN_TEST_LOG") == "" {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}
