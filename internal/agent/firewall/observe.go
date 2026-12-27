package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

// maxObservations bounds what is held between two calls of Observations.
const maxObservations = 16384

const (
	unansweredAfter   = time.Minute
	staleBlockedAfter = 10 * time.Minute
)

type observationKey struct {
	flowKey
	path    wardenv1.PathKind
	blocked bool
}

type reportedFlow struct {
	packets uint64
	first   time.Time
}

// Observations returns the traffic since the previous call, and forgets it: each
// entry's connections are new ones, not a running total. Allowed connections are
// reported only if they got a reply, so a port scan never appears among them.
// Blocked entries are kept apart. In enforce mode they are the attempts dropped
// by the final rule, a bounded sample per source that counts retransmissions; in
// observe mode they are answered connections that enforce mode would have
// dropped. Drops by bans and rate limits are not included.
func (m *Manager) Observations(ctx context.Context) ([]*wardenv1.TrafficObservation, error) {
	if err := m.collect(ctx); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*wardenv1.TrafficObservation, 0, len(m.observed))
	for _, o := range m.observed {
		out = append(out, o)
	}
	clear(m.observed)
	slices.SortFunc(out, func(a, b *wardenv1.TrafficObservation) int {
		if c := cmpString(a.SourceIp, b.SourceIp); c != 0 {
			return c
		}
		return int(a.Port) - int(b.Port)
	})
	return out, nil
}

func (m *Manager) collect(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.collectLocked(ctx)
}

func (m *Manager) flows(names ...string) (map[flowKey]flowEntry, error) {
	out := map[flowKey]flowEntry{}
	for _, name := range names {
		entries, err := m.k.flowSet(name)
		if err != nil {
			return nil, fmt.Errorf("read traffic set %s: %w", name, err)
		}
		for _, e := range entries {
			e.Packets = attempts(name, e.Packets)
			out[e.flowKey] = e
		}
	}
	return out, nil
}

// attempts turns an element's counter into packets: see plan.Main on why the
// blocked sets count all but the first twice.
func attempts(set string, counter uint64) uint64 {
	if set == plan.SetBlocked4 || set == plan.SetBlocked6 {
		return (counter + 1) / 2
	}
	return counter
}

// collectLocked moves what the kernel sets hold into the buffer. A connection
// is still tracked for at least 30 seconds after it ends, so calling this more
// often than that misses none. m.mu must be held.
func (m *Manager) collectLocked(ctx context.Context) error {
	spec := m.inForce()
	if spec == nil {
		return nil
	}
	seen, err := m.flows(plan.SetSeen4, plan.SetSeen6)
	if err != nil {
		return err
	}
	blocked, err := m.flows(plan.SetBlocked4, plan.SetBlocked6)
	if err != nil {
		return err
	}
	now := m.now()
	if err := m.collectAnswered(ctx, seen, blocked, !spec.Enforce, now); err != nil {
		return err
	}
	if err := m.evictBlocked(blocked); err != nil {
		return err
	}
	for key := range m.reported {
		if _, ok := blocked[key]; !ok {
			delete(m.reported, key)
		}
	}
	// In observe mode an unanswered attempt is nobody's traffic.
	if !spec.Enforce {
		return nil
	}
	for key, e := range blocked {
		last := m.reported[key]
		delta := e.Packets
		if e.Packets >= last.packets {
			delta -= last.packets
		}
		if delta == 0 {
			continue
		}
		at := now.Add(-max(e.Timeout-e.Expires, 0))
		if last.first.IsZero() {
			last.first = at
		}
		path := wardenv1.PathKind_PATH_KIND_IP
		if m.k.routedVia(key.Source, plan.WireGuardInterface) {
			path = wardenv1.PathKind_PATH_KIND_WIREGUARD
		}
		if m.observe(observationKey{key, path, true}, delta, last.first, at) {
			m.reported[key] = reportedFlow{e.Packets, last.first}
		}
	}
	return nil
}

// collectAnswered reports the seen flows that conntrack shows a reply for and
// resets their counters. With wouldBlock, those also in blocked are reported as
// blocked: they got through only because nothing is dropped yet.
func (m *Manager) collectAnswered(ctx context.Context, seen, blocked map[flowKey]flowEntry, wouldBlock bool, now time.Time) error {
	if len(seen) == 0 {
		return nil
	}
	mesh, err := m.k.addresses(plan.WireGuardInterface)
	if err != nil {
		return fmt.Errorf("read mesh address: %w", err)
	}
	answered := map[flowKey]wardenv1.PathKind{}
	err = m.k.connections(ctx, func(c connection) {
		key := flowKey{c.Source, c.Proto, c.Port}
		if _, ok := seen[key]; !ok || !c.Replied {
			return
		}
		answered[key] = wardenv1.PathKind_PATH_KIND_IP
		if slices.Contains(mesh, c.Destination) {
			answered[key] = wardenv1.PathKind_PATH_KIND_WIREGUARD
		}
	})
	if err != nil {
		return fmt.Errorf("read connections: %w", err)
	}

	var done4, done6 []flowKey
	for key, path := range answered {
		e := seen[key]
		_, refused := blocked[key]
		first := now.Add(-max(e.Timeout-e.Expires, 0))
		if !m.observe(observationKey{key, path, wouldBlock && refused}, max(e.Packets, 1), first, now) {
			continue
		}
		if key.Source.Is4() {
			done4 = append(done4, key)
		} else {
			done6 = append(done6, key)
		}
	}
	// Attempts still unanswered after a while never will be. Internet noise would
	// otherwise fill the set and hide real traffic.
	for key, e := range seen {
		if _, ok := answered[key]; ok || e.Timeout-e.Expires < unansweredAfter {
			continue
		}
		if key.Source.Is4() {
			done4 = append(done4, key)
		} else {
			done6 = append(done6, key)
		}
	}
	return m.deleteFlows(map[string][]flowKey{plan.SetSeen4: done4, plan.SetSeen6: done6})
}

// evictBlocked makes room in a blocked set that is filling up.
func (m *Manager) evictBlocked(blocked map[flowKey]flowEntry) error {
	var count4, count6 int
	for key := range blocked {
		if key.Source.Is4() {
			count4++
		} else {
			count6++
		}
	}
	var old4, old6 []flowKey
	for key, e := range blocked {
		if e.Timeout-e.Expires < staleBlockedAfter {
			continue
		}
		if key.Source.Is4() && count4 > plan.MaxBlockedFlows/2 {
			old4 = append(old4, key)
		} else if key.Source.Is6() && count6 > plan.MaxBlockedFlows/2 {
			old6 = append(old6, key)
		}
	}
	return m.deleteFlows(map[string][]flowKey{plan.SetBlocked4: old4, plan.SetBlocked6: old6})
}

func (m *Manager) deleteFlows(bySet map[string][]flowKey) error {
	for name, keys := range bySet {
		if len(keys) == 0 {
			continue
		}
		if err := m.k.deleteFlowKeys(name, keys); err != nil {
			return fmt.Errorf("reset traffic set %s: %w", name, err)
		}
	}
	return nil
}

// observe adds to the buffer and reports false when it is full.
func (m *Manager) observe(key observationKey, connections uint64, first, last time.Time) bool {
	o := m.observed[key]
	if o == nil {
		if len(m.observed) >= maxObservations {
			return false
		}
		protocol := wardenv1.Protocol_PROTOCOL_TCP
		if key.Proto == plan.ProtoUDP {
			protocol = wardenv1.Protocol_PROTOCOL_UDP
		}
		o = &wardenv1.TrafficObservation{
			SourceIp: key.Source.String(), Protocol: protocol, Port: uint32(key.Port),
			Path: key.path, Blocked: key.blocked, FirstSeen: timestamppb.New(first),
		}
		m.observed[key] = o
	}
	o.Connections += connections
	o.LastSeen = timestamppb.New(last)
	return true
}

// Blocked is a recent connection attempt that no rule allows.
type Blocked struct {
	Source      netip.Addr
	Protocol    wardenv1.Protocol
	Port        uint16
	Connections uint64 // attempts, counting retransmissions
	LastSeen    time.Time
}

// Blocked returns what was refused in the last hour, or in observe mode would
// have been, newest first. Reading it consumes nothing. The
// kernel keeps a bounded number of entries, and only a few new ones per source,
// so a scan shows up as a sample. Banned sources are not listed.
func (m *Manager) Blocked(ctx context.Context) ([]Blocked, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var out []Blocked
	for _, name := range []string{plan.SetBlocked4, plan.SetBlocked6} {
		entries, err := m.k.flowSet(name)
		if err != nil {
			return nil, fmt.Errorf("read blocked traffic: %w", err)
		}
		for _, e := range entries {
			protocol := wardenv1.Protocol_PROTOCOL_TCP
			if e.Proto == plan.ProtoUDP {
				protocol = wardenv1.Protocol_PROTOCOL_UDP
			}
			out = append(out, Blocked{e.Source, protocol, e.Port, attempts(name, e.Packets), now.Add(-max(e.Timeout-e.Expires, 0))})
		}
	}
	slices.SortFunc(out, func(a, b Blocked) int { return b.LastSeen.Compare(a.LastSeen) })
	return out, nil
}
