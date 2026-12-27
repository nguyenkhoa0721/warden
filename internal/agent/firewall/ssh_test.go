package firewall

import (
	"errors"
	"slices"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

func TestUnknownSSHPortRefusesOnlyEnforcing(t *testing.T) {
	f := newFixture(t)
	f.confirmed(f.manager(), 1)
	f.local = Access{}
	if err := apply(f.manager(), 2); !errors.Is(err, ErrSSHPortUnknown) || !errors.Is(err, ErrLockout) {
		t.Fatalf("enforce with an unknown port: %v", err)
	}
	if f.k.revision() != 1 {
		t.Fatal("something changed")
	}
	// Neither boot nor the way back to observing may depend on it.
	f.k.main = nil
	if res, err := f.manager().Boot(ctx); err != nil || res.Source != SourceConfirmed {
		t.Fatal(res, err)
	}
	s := spec(2)
	s.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	m := f.manager()
	if _, err := m.Apply(ctx, &wardenv1.ApplyFirewall{Spec: s}); err != nil {
		t.Fatal(err)
	}
	if err := m.Rollback(ctx, 2); err != nil || f.k.revision() != 1 {
		t.Fatal(err)
	}
}

func TestIsolationKeepsEveryListeningSSHPort(t *testing.T) {
	f := newFixture(t)
	f.local = Access{SSHPorts: []uint16{2200, 2222}}
	order := &wardenv1.IsolateServer{KeepHubCidrs: []string{"192.0.2.1/32"}, HubPort: 443, KeepAdminCidrs: []string{"192.0.2.2/32"}, SshPort: 22}
	if err := f.manager().Isolate(ctx, order); err != nil {
		t.Fatal(err)
	}
	want := []plan.PortRange{{First: 22, Last: 22}, {First: 2200, Last: 2200}, {First: 2222, Last: 2222}}
	check := func(when string) {
		t.Helper()
		in, out, other := 0, 0, 0
		for _, c := range f.k.isolation.Chains {
			for _, r := range c.Rules {
				switch {
				case slices.Equal(r.DPorts, want):
					in++
				case slices.Equal(r.SPorts, want):
					out++
				case len(r.DPorts) > 1 || len(r.SPorts) > 1:
					other++
				}
			}
		}
		if in != 1 || out != 1 || other != 0 {
			t.Fatalf("%s: %d in, %d out, %d others", when, in, out, other)
		}
	}
	check("isolated")
	// At boot sshd cannot be asked yet.
	f.local = Access{}
	f.k.isolation = nil
	f.now = f.now.Add(time.Hour)
	if _, err := f.manager().Boot(ctx); err != nil {
		t.Fatal(err)
	}
	check("after a boot")
}
