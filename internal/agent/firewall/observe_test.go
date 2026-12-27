package firewall

import (
	"context"
	"errors"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

// drops reports whether any rule or chain of a table can drop a packet.
func drops(t *plan.Table) bool {
	for _, c := range t.Chains {
		if c.Drop {
			return true
		}
		for _, r := range c.Rules {
			if r.Verdict == plan.VerdictDrop {
				return true
			}
		}
	}
	return false
}

func TestServerWithoutAPolicyIsObserved(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	observing := func(when string) {
		t.Helper()
		if f.k.main == nil || f.k.revision() != observeRevision || drops(f.k.main) {
			t.Fatalf("%s: not observing", when)
		}
		st, err := f.manager().Status(ctx)
		if err != nil || st.Firewall != nil || st.BansEnforced || st.Pending {
			t.Fatalf("%s: reported as a policy: %+v %v", when, st, err)
		}
	}
	if err := f.manager().Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	observing("first start")
	res, err := f.manager().SyncBans(ctx, bans(f, time.Hour, "203.0.113.9/32"))
	if err != nil || res.Enforced {
		t.Fatalf("bans: %+v %v", res, err)
	}
	observing("with a ban")
	f.k.main = nil
	if r, err := f.manager().Boot(ctx); err != nil || r.Source != SourceObserve {
		t.Fatalf("boot: %+v %v", r, err)
	}
	observing("after a boot")

	if err := apply(f.manager(), 1); err != nil {
		t.Fatal(err)
	}
	if f.k.revision() != 1 || !drops(f.k.main) {
		t.Fatal("the first policy did not replace the observing ruleset")
	}
	if err := f.manager().Rollback(ctx, 1); err != nil {
		t.Fatal(err)
	}
	observing("after rolling back the first policy")

	reserved := spec(observeRevision)
	if _, err := f.manager().Apply(ctx, &wardenv1.ApplyFirewall{Spec: reserved}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the reserved revision: %v", err)
	}
}

func TestObservingIsGivenUpOnlyIfItBroughtConntrack(t *testing.T) {
	ctx := context.Background()
	stop := func(f *fixture, want bool) {
		t.Helper()
		if got, err := f.manager().StopObserving(ctx); err != nil || got != want {
			t.Fatalf("StopObserving = %v, %v; want %v", got, err, want)
		}
	}
	reconcile := func(f *fixture) {
		t.Helper()
		if err := f.manager().Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}

	busy := newFixture(t)
	busy.k.tracked, busy.k.limit = 40, 100
	reconcile(busy)
	stop(busy, false)

	idle := newFixture(t)
	reconcile(idle)
	idle.k.tracked, idle.k.limit = 95, 100
	stop(idle, true)
	// Neither a repair nor a boot brings it back.
	reconcile(idle)
	if r, err := idle.manager().Boot(ctx); err != nil || r.Source != SourceNone || idle.k.main != nil {
		t.Fatalf("boot: %+v %v", r, err)
	}
	// A policy still loads, and is never given up.
	idle.confirmed(idle.manager(), 1)
	stop(idle, false)
	if idle.k.revision() != 1 {
		t.Fatal("the policy was removed")
	}

	pending := newFixture(t)
	reconcile(pending)
	if err := apply(pending.manager(), 1); err != nil {
		t.Fatal(err)
	}
	stop(pending, false)
}

func TestRulesThatWouldRefuseAnAdminAreNotApplied(t *testing.T) {
	valid, err := plan.Validate(spec(1))
	if err != nil {
		t.Fatal(err)
	}
	table := plan.Main(valid, plan.Env{})
	if err := checkReachable(table, valid); err != nil {
		t.Fatal(err)
	}
	table.Chains[0].Rules = append([]plan.Rule{{Verdict: plan.VerdictDrop}}, table.Chains[0].Rules...)
	if err := checkReachable(table, valid); !errors.Is(err, ErrLockout) {
		t.Fatalf("got %v", err)
	}
	valid.Enforce = false
	if err := checkReachable(table, valid); err != nil {
		t.Fatalf("observe mode drops nothing: %v", err)
	}
}
