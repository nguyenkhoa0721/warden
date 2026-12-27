package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

// fileIsolationSSH holds the ports sshd listened on when the server was
// isolated, so that a boot, which cannot ask, keeps them open too.
const fileIsolationSSH = "firewall/isolation-ssh"

const maxSSHPorts = 16

// Isolate cuts this machine off from everything but the hubs and admin SSH,
// including open connections and container traffic. It survives reboots and is
// never rolled back on its own; only Release undoes it.
func (m *Manager) Isolate(ctx context.Context, cmd *wardenv1.IsolateServer) error {
	iso, err := plan.ParseIsolation(cmd)
	if err != nil {
		return err
	}
	// An isolation is an emergency: a wrong SSH port in the order does not
	// stop it, the ports sshd does listen on are kept open as well.
	var listening []string
	if m.opts.LocalAccess != nil {
		a := m.opts.LocalAccess()
		for _, hub := range a.HubAddrs {
			if !contains(iso.Hubs, hub) {
				return fmt.Errorf("%w: hub %v would be cut off", ErrLockout, hub)
			}
		}
		for _, p := range a.SSHPorts {
			listening = append(listening, strconv.Itoa(int(p)))
		}
	}
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	before := &wardenv1.IsolateServer{}
	had, _ := m.store.load(fileIsolation, before)
	beforeSSH := m.store.names(fileIsolationSSH)
	if err := m.store.saveNames(fileIsolationSSH, listening); err != nil {
		return err
	}
	if err := m.store.save(fileIsolation, cmd); err != nil {
		return err
	}
	if _, err := m.loadIsolation(); err != nil {
		var undo error
		if had {
			undo = m.store.save(fileIsolation, before)
		} else {
			undo = m.store.remove(fileIsolation)
		}
		undo = errors.Join(undo, m.store.saveNames(fileIsolationSSH, beforeSSH))
		return errors.Join(err, undo)
	}
	kept := slices.Concat(iso.Hubs, iso.Admins)
	// The rules already drop these; forgetting them keeps them from resuming
	// after a release.
	err = m.k.deleteConnections(ctx, func(c connection) bool {
		return !c.Source.IsLoopback() && !contains(kept, c.Source) && !contains(kept, c.Destination)
	})
	if err != nil {
		m.log.Warn("cut connections", "error", err)
	}
	m.log.Warn("server isolated")
	return nil
}

// Release ends the isolation. Blocked peers stay blocked.
func (m *Manager) Release(ctx context.Context) error {
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := m.store.remove(fileIsolation, fileIsolationSSH); err != nil {
		return err
	}
	_, err = m.loadIsolation()
	return err
}

// BlockPeer drops everything from and to an isolated server's addresses.
func (m *Manager) BlockPeer(ctx context.Context, cmd *wardenv1.BlockIsolatedPeer) error {
	if cmd.GetServerId() == "" || len(cmd.ServerId) > plan.MaxServerIDSize {
		return fmt.Errorf("%w: server ID", ErrInvalid)
	}
	blocked, err := plan.ParsePrefixes(cmd.Cidrs, plan.MaxPeerCIDRs)
	if err != nil {
		return err
	}
	if len(blocked) == 0 {
		return fmt.Errorf("%w: no CIDRs to block", ErrInvalid)
	}
	for _, p := range blocked {
		if p.Addr().Is4() && p.Bits() < minBanBits4 || p.Addr().Is6() && p.Bits() < minBanBits6 || plan.Overlaps(p, neverBanned) {
			return fmt.Errorf("%w: %v cannot be blocked", ErrInvalid, p)
		}
	}
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	required := m.required()
	for _, p := range blocked {
		if plan.Overlaps(p, required) {
			return fmt.Errorf("%w: %v overlaps a hub or admin address", ErrLockout, p)
		}
	}
	old, err := m.store.peers()
	if err != nil {
		return err
	}
	next := append(slices.DeleteFunc(slices.Clone(old), func(p *wardenv1.BlockIsolatedPeer) bool { return p.ServerId == cmd.ServerId }), cmd)
	if len(next) > plan.MaxPeers {
		return fmt.Errorf("%w: more than %d blocked peers", ErrInvalid, plan.MaxPeers)
	}
	if err := m.store.savePeers(next); err != nil {
		return err
	}
	if _, err := m.loadIsolation(); err != nil {
		return errors.Join(err, m.store.savePeers(old))
	}
	err = m.k.deleteConnections(ctx, func(c connection) bool {
		return contains(blocked, c.Source) || contains(blocked, c.Destination)
	})
	if err != nil {
		m.log.Warn("cut peer connections", "error", err)
	}
	return nil
}

// ReleasePeer lifts BlockPeer. Releasing a server that is not blocked succeeds.
func (m *Manager) ReleasePeer(ctx context.Context, cmd *wardenv1.ReleaseIsolatedPeer) error {
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	peers, err := m.store.peers()
	if err != nil {
		return err
	}
	peers = slices.DeleteFunc(peers, func(p *wardenv1.BlockIsolatedPeer) bool { return p.ServerId == cmd.GetServerId() })
	if err := m.store.savePeers(peers); err != nil {
		return err
	}
	_, err = m.loadIsolation()
	return err
}

// required lists the hub and admin addresses, which no peer block may cover.
func (m *Manager) required() []netip.Prefix {
	var out []netip.Prefix
	stored := &wardenv1.ProtectedAccess{}
	if found, err := m.store.load(fileProtected, stored); found && err == nil {
		if p, err := plan.ParseProtected(stored, false); err == nil {
			out = slices.Concat(p.Hubs, p.Admins)
		}
	}
	if spec := m.inForce(); spec != nil {
		out = slices.Concat(out, spec.Protected.Hubs, spec.Protected.Admins)
	}
	if m.opts.LocalAccess != nil {
		for _, a := range m.opts.LocalAccess().HubAddrs {
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// wantIsolation reports whether the files call for table inet warden_isolate.
func (m *Manager) wantIsolation() bool {
	found, _ := m.store.load(fileIsolation, &wardenv1.IsolateServer{})
	peers, _ := m.store.peers()
	return found || len(peers) > 0
}

// loadIsolation makes table inet warden_isolate match the files and reports
// whether the server is isolated. An unreadable file leaves the table as it is.
func (m *Manager) loadIsolation() (bool, error) {
	var iso *plan.Isolation
	cmd := &wardenv1.IsolateServer{}
	found, err := m.store.load(fileIsolation, cmd)
	if err != nil {
		return false, err
	}
	if found {
		if iso, err = plan.ParseIsolation(cmd); err != nil {
			return false, fmt.Errorf("stored isolation: %w", err)
		}
	}
	peers, err := m.store.peers()
	if err != nil {
		return false, err
	}
	var prefixes []netip.Prefix
	for _, p := range peers {
		parsed, err := plan.ParsePrefixes(p.Cidrs, plan.MaxPeerCIDRs)
		if err != nil {
			return false, fmt.Errorf("stored peer: %w", err)
		}
		prefixes = append(prefixes, parsed...)
	}
	table := plan.Isolate(iso, prefixes)
	if iso != nil {
		keepSSHPorts(table, iso, m.sshPorts())
	}
	if err := m.k.replaceIsolation(table); err != nil {
		return false, fmt.Errorf("apply isolation: %w", err)
	}
	return iso != nil, nil
}

// sshPorts lists what was listening at isolation and what is listening now.
func (m *Manager) sshPorts() []uint16 {
	var out []uint16
	for _, name := range m.store.names(fileIsolationSSH) {
		if p, err := strconv.ParseUint(name, 10, 16); err == nil && p != 0 {
			out = append(out, uint16(p))
		}
	}
	if m.opts.LocalAccess != nil {
		out = append(out, m.opts.LocalAccess().SSHPorts...)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxSSHPorts)]
}

// keepSSHPorts lets the admins reach these ports too, wherever the table lets
// them reach the one the order names.
func keepSSHPorts(t *plan.Table, iso *plan.Isolation, ports []uint16) {
	named := []plan.PortRange{{First: iso.SSHPort, Last: iso.SSHPort}}
	all := slices.Clone(named)
	for _, p := range ports {
		if p != iso.SSHPort {
			all = append(all, plan.PortRange{First: p, Last: p})
		}
	}
	adminsOnly := func(list []netip.Prefix) bool {
		return len(list) > 0 && !slices.ContainsFunc(list, func(p netip.Prefix) bool { return !slices.Contains(iso.Admins, p) })
	}
	for _, c := range t.Chains {
		for i := range c.Rules {
			r := &c.Rules[i]
			switch {
			case adminsOnly(r.Source) && slices.Equal(r.DPorts, named):
				r.DPorts = all
			case adminsOnly(r.Dest) && slices.Equal(r.SPorts, named):
				r.SPorts = all
			}
		}
	}
}
