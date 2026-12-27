package firewall

import (
	"context"
	"errors"
	"fmt"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// Status is what is in force, read back from the kernel.
type Status struct {
	// Firewall is the specification whose table is loaded, or nil.
	Firewall *wardenv1.FirewallSpec
	Pending  bool
	Deadline time.Time // zero unless Pending
	Isolated bool
	// BansEnforced is false in observe mode, where bans, CrowdSec's included,
	// are loaded but drop nothing, and before any ruleset is applied.
	BansEnforced bool
}

// Status reports the current state.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	var out Status
	unlock, err := m.lock(ctx)
	if err != nil {
		return out, err
	}
	defer unlock()
	present, rev, err := m.k.mainState()
	if err != nil {
		return out, fmt.Errorf("read ruleset in force: %w", err)
	}
	if spec := m.inForce(); spec != nil {
		out.BansEnforced = spec.Enforce
	}
	out.Pending, _ = m.pending()
	if out.Pending {
		out.Deadline, _ = m.store.deadline()
	}
	if present {
		for _, file := range []string{filePending, fileConfirmed, filePrevious} {
			if s, err := m.store.spec(file); err == nil && s.GetRevision() == rev {
				out.Firewall = s
				break
			}
		}
	}
	iso := &wardenv1.IsolateServer{}
	found, _ := m.store.load(fileIsolation, iso)
	table, err := m.k.isolationPresent()
	if err != nil {
		return out, fmt.Errorf("read isolation: %w", err)
	}
	out.Isolated = found && table
	return out, nil
}

// BootResult says what Boot loaded.
type BootResult struct {
	Source   Source
	Isolated bool
}

// Boot restores the firewall of a machine that has just started: the confirmed
// ruleset, else the previous one, else an emergency one, or the observing one
// when there was never a policy, with bans, isolation and blocked peers. A change that was never confirmed is discarded.
func (m *Manager) Boot(ctx context.Context) (BootResult, error) {
	var out BootResult
	unlock, err := m.lock(ctx)
	if err != nil {
		return out, err
	}
	defer unlock()
	var errMain, errIso error
	out.Source, errMain = m.restore(ctx)
	out.Isolated, errIso = m.loadIsolation()
	return out, errors.Join(errMain, errIso)
}

// Reconcile makes the kernel agree with the files, which it may not after a
// crash, a restart or someone flushing the ruleset. A pending change stays only
// while its ruleset is in force and its timer is running.
func (m *Manager) Reconcile(ctx context.Context) error {
	return m.reconcile(ctx, true)
}

func (m *Manager) reconcile(ctx context.Context, full bool) error {
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	present, rev, err := m.k.mainState()
	if err != nil {
		return fmt.Errorf("read ruleset in force: %w", err)
	}
	var errMain error
	if exists, pending := m.pending(); exists {
		keep := pending != nil && present && rev == pending.Revision
		if keep {
			deadline, err := m.store.deadline()
			keep = err == nil && !m.now().After(deadline)
		}
		if keep {
			keep, err = m.timer.active(ctx, rev)
			keep = keep && err == nil
		}
		if !keep {
			m.log.Warn("discarding an unfinished firewall change", "revision", pending.GetRevision())
			_, errMain = m.restore(ctx)
			m.stopTimer(ctx, pending.GetRevision())
		}
	} else {
		confirmed, cerr := m.store.spec(fileConfirmed)
		previous, perr := m.store.spec(filePrevious)
		known := confirmed != nil || previous != nil || cerr != nil || perr != nil
		switch {
		case known && (!present || confirmed != nil && rev != confirmed.Revision):
			m.log.Warn("firewall was not in force, restoring")
			_, errMain = m.restore(ctx)
		case !known && m.observingOff():
			if present {
				errMain = m.k.replaceMain(nil)
			}
		case !known && (!present || rev != observeRevision):
			_, errMain = m.restore(ctx)
		}
	}
	// Sets may lag behind the files after a crash between the two writes.
	if full {
		errMain = errors.Join(errMain, m.syncSets())
	}

	wantIso := m.wantIsolation()
	haveIso, err := m.k.isolationPresent()
	if err != nil {
		return errors.Join(errMain, fmt.Errorf("read isolation: %w", err))
	}
	if full || wantIso != haveIso {
		_, err = m.loadIsolation()
	}
	return errors.Join(errMain, err)
}

// syncSets rewrites the ban and interface sets of the loaded table.
func (m *Manager) syncSets() error {
	spec := m.inForce()
	if spec == nil {
		return nil
	}
	bans, err := m.loadBans()
	if err != nil {
		return err
	}
	sets := bans.sets(m.exempt(spec), m.now())
	sets = append(sets, interfaceSets(m.interfaces())...)
	return m.k.replaceSets(sets)
}

// Intervals of Run.
const (
	observeEvery   = 15 * time.Second
	reconcileEvery = 30 * time.Second
)

// Run reconciles, then keeps the trusted and uplink interfaces current, gathers traffic
// observations and repairs drift until ctx ends.
func (m *Manager) Run(ctx context.Context) error {
	changes, err := m.k.networkChanges(ctx)
	if err != nil {
		return fmt.Errorf("watch interfaces: %w", err)
	}
	if err := m.Reconcile(ctx); err != nil {
		m.log.Error("reconcile firewall", "error", err)
	}
	m.refreshInterfaces(ctx)
	observe := time.NewTicker(observeEvery)
	defer observe.Stop()
	repair := time.NewTicker(reconcileEvery)
	defer repair.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-changes:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("network watch ended")
			}
			m.refreshInterfaces(ctx)
		case <-observe.C:
			if err := m.collect(ctx); err != nil {
				m.log.Warn("collect traffic", "error", err)
			}
		case <-repair.C:
			if err := m.reconcile(ctx, false); err != nil {
				m.log.Error("reconcile firewall", "error", err)
			}
			m.refreshInterfaces(ctx)
		}
	}
}
