package firewall

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

// machine stands in for the kernel and systemd, which keep their state when the
// agent dies.
type machine struct {
	main, isolation *plan.Table
	hosts           map[netip.Addr]time.Duration
	conns           []connection
	sets            map[string]map[flowKey]flowEntry
	foundBridges    []string
	default4        []string
	default6        []string
	trusted         []string
	uplinkSet       []string
	timers          map[uint64]time.Duration
	tracked, limit  uint64 // the connection tracking table

	// crash makes the named operation panic, once; fail makes it return an error.
	crash, fail string
}

func newMachine() *machine {
	return &machine{hosts: map[netip.Addr]time.Duration{}, timers: map[uint64]time.Duration{}, sets: map[string]map[flowKey]flowEntry{}}
}

var errInjected = errors.New("injected")

func (k *machine) at(point string) error {
	if k.crash == point {
		k.crash = ""
		panic(crashed(point))
	}
	if k.fail == point {
		return errInjected
	}
	return nil
}

type crashed string

func (k *machine) replaceMain(t *plan.Table) error {
	if err := k.at("before replace"); err != nil {
		return err
	}
	k.main, k.sets = t, map[string]map[flowKey]flowEntry{}
	clear(k.hosts)
	if t != nil {
		for _, name := range []string{plan.SetBan4, plan.SetBan6} {
			for _, e := range t.Set(name).Elements {
				k.hosts[e.From] = e.Timeout
			}
		}
		k.trusted = t.Set(plan.SetTrusted).Interfaces
		k.uplinkSet = t.Set(plan.SetUplink).Interfaces
	}
	return k.at("after replace")
}

func (k *machine) mainState() (bool, uint64, error) {
	if k.main == nil {
		return false, 0, nil
	}
	rev, _ := plan.Revision(k.main.Chains[0].Rules[0].Comment)
	return true, rev, nil
}

func (k *machine) replaceIsolation(t *plan.Table) error {
	if err := k.at("isolation"); err != nil {
		return err
	}
	k.isolation = t
	return nil
}

func (k *machine) isolationPresent() (bool, error) { return k.isolation != nil, nil }

func (k *machine) replaceSets(sets []plan.Set) error {
	for _, s := range sets {
		switch s.Name {
		case plan.SetTrusted:
			k.trusted = s.Interfaces
			continue
		case plan.SetUplink:
			k.uplinkSet = s.Interfaces
			continue
		}
		*k.main.Set(s.Name) = s
	}
	return nil
}

func (k *machine) updateHosts(add []plan.Element, remove []netip.Addr) error {
	for _, e := range add {
		k.hosts[e.From] = e.Timeout
	}
	for _, a := range remove {
		delete(k.hosts, a)
	}
	return nil
}

func (k *machine) bridges() ([]string, error)           { return slices.Clone(k.foundBridges), nil }
func (k *machine) uplinks() ([]string, []string, error) { return k.default4, k.default6, nil }
func (k *machine) addresses(string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("10.90.0.1")}, nil
}
func (k *machine) routedVia(a netip.Addr, _ string) bool {
	return netip.MustParsePrefix("10.90.0.0/24").Contains(a)
}
func (k *machine) flowSet(name string) ([]flowEntry, error) {
	return slices.Collect(maps.Values(k.sets[name])), nil
}
func (k *machine) networkChanges(context.Context) (<-chan struct{}, error) {
	return make(chan struct{}), nil
}

func (k *machine) deleteFlowKeys(name string, keys []flowKey) error {
	for _, key := range keys {
		delete(k.sets[name], key)
	}
	return nil
}

func (k *machine) conntrackUsage() (uint64, uint64, bool) { return k.tracked, k.limit, k.limit > 0 }

func (k *machine) connections(_ context.Context, fn func(connection)) error {
	for _, c := range k.conns {
		fn(c)
	}
	return nil
}

func (k *machine) deleteConnections(_ context.Context, match func(connection) bool) error {
	k.conns = slices.DeleteFunc(k.conns, match)
	return nil
}

func (k *machine) check() error { return k.at("timer check") }

func (k *machine) start(_ context.Context, rev uint64, after time.Duration) error {
	if err := k.at("before timer"); err != nil {
		return err
	}
	k.timers[rev] = after
	return k.at("after timer")
}

func (k *machine) stop(_ context.Context, rev uint64) error {
	if err := k.at("stop timer"); err != nil {
		return err
	}
	delete(k.timers, rev)
	return nil
}

func (k *machine) active(_ context.Context, rev uint64) (bool, error) {
	_, ok := k.timers[rev]
	return ok, nil
}

// revision is what the kernel enforces; 0 means no table or the emergency one.
func (k *machine) revision() uint64 {
	_, rev, _ := k.mainState()
	return rev
}

type fixture struct {
	t     *testing.T
	k     *machine
	dir   string
	now   time.Time
	local Access
}

func newFixture(t *testing.T) *fixture {
	return &fixture{t: t, k: newMachine(), dir: t.TempDir(), now: time.Unix(1_800_000_000, 0),
		local: Access{SSHPorts: []uint16{22}}}
}

// manager is a fresh process on the same machine.
func (f *fixture) manager() *Manager {
	m, err := newManager(Options{StateDir: f.dir, Now: func() time.Time { return f.now },
		LocalAccess: func() Access { return f.local }}, f.k, f.k)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

func (f *fixture) crashes(point string, call func()) {
	f.t.Helper()
	f.k.crash = point
	defer func() {
		if r := recover(); r != crashed(point) {
			f.t.Fatalf("did not crash at %q: %v", point, r)
		}
	}()
	call()
}

// fire runs what the timer of a revision would: warden-fw rollback.
func (f *fixture) fire(rev uint64) {
	f.t.Helper()
	if _, ok := f.k.timers[rev]; !ok {
		return
	}
	delete(f.k.timers, rev)
	if err := f.manager().Rollback(context.Background(), rev); err != nil && !errors.Is(err, ErrConfirmed) {
		f.t.Fatal(err)
	}
}

func spec(rev uint64) *wardenv1.FirewallSpec {
	return &wardenv1.FirewallSpec{
		Revision: rev,
		Mode:     wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"192.0.2.1/32"},
			AdminCidrs: []string{"192.0.2.2/32"}, SshPort: 22},
		Rules: []*wardenv1.FirewallRule{{Id: "web", Path: wardenv1.PathKind_PATH_KIND_IP, Protocol: wardenv1.Protocol_PROTOCOL_TCP,
			Ports: []*wardenv1.PortRange{{First: 80, Last: 80}}, SourceCidrs: []string{"0.0.0.0/0"}}},
	}
}

func apply(m *Manager, rev uint64) error {
	_, err := m.Apply(context.Background(), &wardenv1.ApplyFirewall{Spec: spec(rev)})
	return err
}

func (f *fixture) confirmed(m *Manager, rev uint64) {
	f.t.Helper()
	if err := apply(m, rev); err != nil {
		f.t.Fatal(err)
	}
	if err := m.Confirm(context.Background(), rev); err != nil {
		f.t.Fatal(err)
	}
}

func bans(f *fixture, ttl time.Duration, cidrs ...string) *wardenv1.SyncBans {
	out := &wardenv1.SyncBans{}
	for _, c := range cidrs {
		out.Add = append(out.Add, &wardenv1.Ban{Cidr: c, ExpiresAt: timestamppb.New(f.now.Add(ttl))})
	}
	return out
}
