package ops

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// expectedRules adds, to a saved table, the old paths still open for rules that
// are being moved.
func expectedRules(rules []policy.Rule, open []store.PathMigration) []policy.Rule {
	out := slices.Clone(rules)
	for _, m := range open {
		for _, r := range rules {
			if r.ID == m.RuleID && r.Path != m.OldPath {
				r.ID, r.Path = r.ID+"-old", m.OldPath
				out = append(out, r)
			}
		}
	}
	return out
}

// editable drops the locked rows, which describe access nothing can remove.
func editable(rules []policy.Rule) []policy.Rule {
	return slices.DeleteFunc(slices.Clone(rules), func(r policy.Rule) bool { return r.Locked })
}

func compile(f policy.Fleet, rules []policy.Rule, revision uint64) (map[string]*wardenv1.FirewallSpec, error) {
	// Every agent refuses such a ruleset, so say it before anyone approves one.
	if len(f.Hubs) == 0 {
		return nil, &Error{Code: CodeConflict, Reason: "no_hub_address",
			Message: "The hub does not know its own address, set WARDEN_HUB_ADDRESSES and restart the hub"}
	}
	if err := policy.Validate(f, rules); err != nil {
		return nil, &Error{Code: CodeInvalid, Message: fmt.Sprintf("Rule is not valid: %v", err), Reason: policy.ReasonInvalidRule}
	}
	specs, err := policy.Compile(f, rules, revision)
	if err != nil {
		return nil, invalid("Could not compile rule: %v", err)
	}
	return specs, nil
}

// withModes returns the fleet as it would be with some servers switched.
func withModes(f policy.Fleet, only []string, mode string) (policy.Fleet, map[string]string, error) {
	next := f
	next.Servers = slices.Clone(f.Servers)
	modes := map[string]string{}
	want := wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	switch mode {
	case "":
		return next, modes, nil
	case "observe":
	case "enforce":
		want = wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE
	default:
		return next, nil, invalid("Mode must be observe or enforce")
	}
	for i, v := range next.Servers {
		if len(only) == 0 || slices.Contains(only, v.ID) {
			next.Servers[i].Mode, modes[v.ID] = want, mode
		}
	}
	return next, modes, nil
}

// blockingOff warns of every server that would go from enforce to observe. It
// comes from the hub so that it shows whoever asked, a person or an AI client.
func blockingOff(before, after policy.Fleet) []policy.Warning {
	var out []policy.Warning
	for i, v := range before.Servers {
		if v.Mode == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE && after.Servers[i].Mode != v.Mode {
			out = append(out, policy.Warning{Level: "danger", ServerID: v.ID, Reason: policy.ReasonBlockingOff,
				Text: "Turn off blocking on " + v.Name + ": every port reopens, including for banned IPs"})
		}
	}
	return out
}

// rollout plans a change of the firewall table, the modes or both.
func (b *builder) rollout(cur store.PolicyVersion, before, after []store.PathMigration, rules []policy.Rule,
	only []string, mode string) error {
	busy, err := b.s.rolloutRunning(b.ctx)
	if err != nil {
		return err
	}
	if busy {
		return conflict("A firewall change or an update is already in progress")
	}
	for _, id := range only {
		if _, err := b.server(id); err != nil {
			return err
		}
	}
	next, modes, err := withModes(b.fleet, only, mode)
	if err != nil {
		return err
	}
	// First, so that no cap on the list can drop them.
	b.plan.Warnings = append(b.plan.Warnings, blockingOff(b.fleet, next)...)
	// Agents refuse a revision older than the one they confirmed.
	revision, err := b.s.nextRevision(b.ctx)
	if err != nil {
		return err
	}
	old, err := compile(b.fleet, expectedRules(cur.Rules, before), revision)
	if err != nil {
		return err
	}
	specs, err := compile(next, expectedRules(rules, after), revision)
	if err != nil {
		return err
	}
	if err := policy.CheckLockout(next, specs); err != nil {
		return &Error{Code: CodeInvalid, Message: fmt.Sprintf("This change would lock you out of admin access: %v", err),
			Reason: lockoutReason(err)}
	}
	mesh, roles, err := b.meshChanges(expectedRules(cur.Rules, before), expectedRules(rules, after), meshChange{}, nil)
	if err != nil {
		return err
	}
	var targets []string
	for _, v := range b.enrolled() {
		changed := !proto.Equal(old[v.ID], specs[v.ID]) || mesh[v.ID] != nil || roles[v.ID] != nil
		switch {
		case slices.Contains(only, v.ID), len(only) == 0 && changed:
			targets = append(targets, v.ID)
		case changed:
			b.warn("warning", v.ID, "Server "+v.Name+" also changes rules but was not selected")
		}
	}
	// Compiling uses what is known now on both sides, so a newly confirmed
	// address shows as no change although agents still hold the old sources.
	if len(targets) == 0 && len(only) == 0 {
		for _, v := range b.enrolled() {
			targets = append(targets, v.ID)
		}
	}
	if len(targets) == 0 {
		return invalid("No server changes")
	}
	// The first server is the canary: online, and not the one deploys come from.
	rank := func(id string) int {
		v := b.servers[id]
		switch {
		case v.Status != store.ServerOnline:
			return 2
		case v.IsController:
			return 1
		}
		return 0
	}
	slices.SortStableFunc(targets, func(x, y string) int { return rank(x) - rank(y) })
	isolated := b.isolated()
	for i, id := range targets {
		stage := stageOf(i, len(targets))
		// A server added since an isolation learns of it here: blocking is an
		// approved command, so the hub cannot send it by itself.
		if err := b.blockPeers(stage, id, isolated); err != nil {
			return err
		}
		if err := b.meshCommands(stage, []string{id}, mesh, roles); err != nil {
			return err
		}
		n, err := b.command(id, commandTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_ApplyFirewall{ApplyFirewall: &wardenv1.ApplyFirewall{
				Spec: specs[id], ConfirmWithin: durationpb.New(b.s.cfg.ConfirmWithin)}}
		})
		if err != nil {
			return err
		}
		b.add(stage, id, n)
	}
	b.plan.Confirm = true
	for _, d := range policy.Diff(next, old, specs) {
		if slices.Contains(targets, d.ServerID) {
			b.plan.Changes = append(b.plan.Changes, d)
		}
	}
	b.showSources(targets, specs)
	if err := b.showAdminChanges(targets, specs); err != nil {
		return err
	}
	states, err := b.s.store.ServerFirewalls(b.ctx)
	if err != nil {
		return err
	}
	outdated := outdatedServerLists(next, states)
	refreshed := 0
	for _, id := range targets {
		if outdated[id] {
			refreshed++
		}
	}
	if refreshed > 0 {
		b.warn("info", "", fmt.Sprintf("Also updates the list of addresses that are never banned, on %s", servers(refreshed)))
	}
	if err := b.s.closingWarnings(b.ctx, targets, old, specs, next, &b.plan.Warnings); err != nil {
		return err
	}
	b.plan.Effect.Blocked = isolated
	b.plan.Warnings = append(b.plan.Warnings, policy.Warnings(next, rules)...)
	observations, err := b.s.observations(b.ctx, targets)
	if err != nil {
		return err
	}
	for _, blocked := range policy.Simulate(observations, specs) {
		if len(b.plan.Warnings) >= 100 {
			break
		}
		if slices.Contains(targets, blocked.ServerID) {
			b.warn("danger", blocked.ServerID, fmt.Sprintf("Will block %s from port %d on %s (%s)",
				blocked.Source, blocked.Port, b.servers[blocked.ServerID].Name, quantity(blocked.Connections, "recent connection")))
		}
	}
	if err := b.relayWarnings(); err != nil {
		return err
	}
	b.plan.Effect.Policy = &policyEffect{Expected: cur.Version, Save: true, Rules: rules, Modes: modes}
	return nil
}

func (b *builder) current() (store.PolicyVersion, []store.PathMigration, error) {
	cur, err := b.s.store.CurrentPolicy(b.ctx)
	if err != nil {
		return cur, nil, err
	}
	open, err := b.s.store.PathMigrations(b.ctx)
	return cur, open, err
}

func (b *builder) firewallApply(params json.RawMessage) error {
	var p struct {
		Rules     []policy.Rule `json:"rules"`
		ServerIDs []string      `json:"server_ids"`
		Mode      string        `json:"mode"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if len(p.Rules) > 500 || len(p.ServerIDs) > 500 {
		return invalid("Too many rules")
	}
	cur, open, err := b.current()
	if err != nil {
		return err
	}
	rules := editable(p.Rules)
	if err := b.rollout(cur, open, open, rules, p.ServerIDs, p.Mode); err != nil {
		return err
	}
	b.plan.Summary = fmt.Sprintf("Apply %s to %s", quantity(len(rules), "firewall rule"), b.names(b.plan.affected()))
	return nil
}

func (b *builder) pathSwitch(params json.RawMessage) error {
	var p struct {
		RuleID string      `json:"rule_id"`
		Path   policy.Path `json:"path"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if p.Path != policy.PathIP && p.Path != policy.PathWireGuard {
		return invalid("Path must be ip or wireguard")
	}
	cur, open, err := b.current()
	if err != nil {
		return err
	}
	rules := slices.Clone(cur.Rules)
	i := slices.IndexFunc(rules, func(r policy.Rule) bool { return r.ID == p.RuleID })
	if i < 0 {
		return ErrNotFound
	}
	if slices.ContainsFunc(open, func(m store.PathMigration) bool { return m.RuleID == p.RuleID }) {
		return conflict("This rule is switching path, close the old path first")
	}
	old := rules[i].Path
	if old == p.Path {
		return invalid("Rule already uses this path")
	}
	rules[i].Path = p.Path
	after := append(slices.Clone(open), store.PathMigration{RuleID: p.RuleID, OldPath: old})
	if err := b.rollout(cur, open, after, rules, nil, ""); err != nil {
		return err
	}
	b.plan.Effect.Policy.OpenRule, b.plan.Effect.Policy.OpenOld = p.RuleID, old
	b.plan.Summary = fmt.Sprintf("Open path %s for rule %q, the old path stays open", p.Path, rules[i].Name)
	return nil
}

func (b *builder) pathCloseOld(params json.RawMessage) error {
	var p struct {
		RuleID string `json:"rule_id"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	cur, open, err := b.current()
	if err != nil {
		return err
	}
	after := slices.DeleteFunc(slices.Clone(open), func(m store.PathMigration) bool { return m.RuleID == p.RuleID })
	if len(after) == len(open) {
		return ErrNotFound
	}
	if err := b.rollout(cur, open, after, cur.Rules, nil, ""); err != nil {
		return err
	}
	b.plan.Effect.Policy.Save, b.plan.Effect.Policy.CloseRule = false, p.RuleID
	b.plan.Summary = "Close the old path of a rule"
	return nil
}

func pairKey(a, c string) [2]string {
	if a > c {
		a, c = c, a
	}
	return [2]string{a, c}
}

// meshState is the routes and relays, with a pending change laid over them.
func (b *builder) meshState(route *routeEffect, relay *store.Relay) (map[[2]string]store.MeshLink, []store.Relay, error) {
	links, err := b.s.store.MeshLinks(b.ctx)
	if err != nil {
		return nil, nil, err
	}
	byPair := map[[2]string]store.MeshLink{}
	for _, l := range links {
		byPair[pairKey(l.ServerA, l.ServerB)] = l
	}
	if route != nil {
		byPair[pairKey(route.A, route.B)] = store.MeshLink{ServerA: route.A, ServerB: route.B, Route: route.Route, RelayIDs: route.Relays}
	}
	relays, err := b.s.store.Relays(b.ctx)
	if err != nil {
		return nil, nil, err
	}
	if relay != nil {
		relays = slices.DeleteFunc(relays, func(r store.Relay) bool { return r.ServerID == relay.ServerID })
		relays = append(relays, *relay)
	}
	return byPair, relays, nil
}

// cut is the servers no mesh may contain: the isolated ones, or they would be
// joined again.
func (b *builder) cut() map[string]bool {
	out := map[string]bool{}
	for _, v := range b.order {
		if v.Status == store.ServerIsolated {
			out[v.ID] = true
		}
	}
	return out
}

// Relays above this share of their limit are warned about and used last.
const relayBusy = 0.8

const defaultRelayMbps = 100

func relayLimit(r store.Relay) float64 {
	if r.MaxMbps > 0 {
		return float64(r.MaxMbps)
	}
	return defaultRelayMbps
}

// orderRelays ranks the relays of one pair: idle enough first, then by how many
// pairs already try each first for its limit, then by present load.
func orderRelays(list []store.Relay, first map[string]int) {
	slices.SortStableFunc(list, func(x, y store.Relay) int {
		busy := func(r store.Relay) int {
			if r.LoadMbps > relayBusy*relayLimit(r) {
				return 1
			}
			return 0
		}
		share := func(r store.Relay) float64 { return float64(first[r.ServerID]+1) / relayLimit(r) }
		return cmp.Or(cmp.Compare(busy(x), busy(y)), cmp.Compare(share(x), share(y)),
			cmp.Compare(x.LoadMbps/relayLimit(x), y.LoadMbps/relayLimit(y)),
			cmp.Compare(x.Priority, y.Priority), cmp.Compare(x.ServerID, y.ServerID))
	})
}

// meshChange is a pending change laid over what the store holds.
type meshChange struct {
	route *routeEffect
	relay *store.Relay
	cut   map[string]bool // servers to leave out; nil means the isolated ones
}

// mesh compiles the rules to WireGuard state and fills in keys and relays.
func (b *builder) mesh(rules []policy.Rule, change meshChange) (map[string]*wardenv1.SyncMesh, error) {
	out, err := policy.CompileMesh(b.fleet, rules)
	if err != nil {
		return nil, invalid("Could not create the WireGuard network: %v", err)
	}
	peers, err := b.s.store.MeshPeers(b.ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.MeshPeer{}
	for _, p := range peers {
		byID[p.ServerID] = p
	}
	links, relays, err := b.meshState(change.route, change.relay)
	if err != nil {
		return nil, err
	}
	cut := change.cut
	if cut == nil {
		cut = b.cut()
	}
	address := func(serverID string) string {
		for _, v := range b.fleet.Servers {
			if v.ID == serverID && len(v.PublicIPs) > 0 {
				return net.JoinHostPort(v.PublicIPs[0].String(), strconv.Itoa(gateway.RelayPort))
			}
		}
		return ""
	}
	first := map[string]int{}
	chosen := map[[2]string][]*wardenv1.MeshRelay{}
	for _, serverID := range slices.Sorted(maps.Keys(out)) {
		m := out[serverID]
		if cut[serverID] {
			// Left alone: it is offline to everyone and takes no mesh commands.
			delete(out, serverID)
			continue
		}
		m.Peers = slices.DeleteFunc(m.Peers, func(p *wardenv1.MeshPeer) bool { return cut[p.GetServerId()] })
		for _, p := range m.Peers {
			p.PublicKey = byID[p.GetServerId()].PublicKey
			key := pairKey(serverID, p.GetServerId())
			link := links[key]
			p.DirectOnly, p.Relays = link.Route == "direct", nil
			if p.DirectOnly {
				continue
			}
			list, done := chosen[key]
			if !done {
				var usable []store.Relay
				for _, r := range relays {
					wanted := link.Route != "relays" || slices.Contains(link.RelayIDs, r.ServerID)
					if r.Enabled && wanted && !cut[r.ServerID] && r.ServerID != key[0] && r.ServerID != key[1] && address(r.ServerID) != "" {
						usable = append(usable, r)
					}
				}
				orderRelays(usable, first)
				for _, r := range usable {
					list = append(list, &wardenv1.MeshRelay{ServerId: r.ServerID, Endpoint: address(r.ServerID)})
				}
				if len(usable) > 0 {
					first[usable[0].ServerID]++
				}
				chosen[key] = list
			}
			for _, r := range list {
				p.Relays = append(p.Relays, proto.CloneOf(r))
			}
		}
	}
	return out, nil
}

// meshChanges returns the new state of the servers whose mesh differs, and the
// new role of every relay whose pairs differ.
func (b *builder) meshChanges(before, after []policy.Rule, change meshChange, force []string) (
	changed map[string]*wardenv1.SyncMesh, roles map[string]*wardenv1.SetRelayRole, err error) {
	old, err := b.mesh(before, meshChange{})
	if err != nil {
		return nil, nil, err
	}
	next, err := b.mesh(after, change)
	if err != nil {
		return nil, nil, err
	}
	changed = map[string]*wardenv1.SyncMesh{}
	for id, m := range next {
		if b.servers[id].Status == store.ServerPending {
			continue
		}
		if !proto.Equal(old[id], m) || slices.Contains(force, id) {
			for _, p := range m.GetPeers() {
				if p.PublicKey == "" {
					return nil, nil, conflict("Server %s has not sent its WireGuard key yet", b.servers[p.GetServerId()].Name)
				}
			}
			changed[id] = m
		}
	}
	_, relays, err := b.meshState(change.route, change.relay)
	if err != nil {
		return nil, nil, err
	}
	_, current, err := b.meshState(nil, nil)
	if err != nil {
		return nil, nil, err
	}
	roles = map[string]*wardenv1.SetRelayRole{}
	cut := b.cut()
	for _, v := range b.enrolled() {
		was, is := relayRole(v.ID, old, current), relayRole(v.ID, next, relays)
		if !cut[v.ID] && !proto.Equal(was, is) {
			roles[v.ID] = is
		}
	}
	return changed, roles, nil
}

// relayRole is what a server forwards for a mesh.
func relayRole(serverID string, mesh map[string]*wardenv1.SyncMesh, relays []store.Relay) *wardenv1.SetRelayRole {
	i := slices.IndexFunc(relays, func(r store.Relay) bool { return r.ServerID == serverID })
	role := &wardenv1.SetRelayRole{}
	if i < 0 || !relays[i].Enabled {
		return role
	}
	role.Enabled, role.ListenPort = true, gateway.RelayPort
	role.MaxBitsPerSecond = uint64(relays[i].MaxMbps) * 1_000_000
	key := func(of, seenBy string) string {
		for _, p := range mesh[seenBy].GetPeers() {
			if p.GetServerId() == of {
				return p.GetPublicKey()
			}
		}
		return ""
	}
	seen := map[[2]string]bool{}
	for _, a := range slices.Sorted(maps.Keys(mesh)) {
		for _, p := range mesh[a].GetPeers() {
			pair := pairKey(a, p.GetServerId())
			uses := slices.ContainsFunc(p.GetRelays(), func(r *wardenv1.MeshRelay) bool { return r.GetServerId() == serverID })
			if !seen[pair] && uses {
				seen[pair] = true
				role.Pairs = append(role.Pairs, &wardenv1.RelayPair{PublicKeyA: key(a, p.GetServerId()), PublicKeyB: p.GetPublicKey()})
			}
		}
	}
	return role
}

// meshCommands adds relay roles and then mesh state to a stage, so that a relay
// knows a pair before the pair tries it.
func (b *builder) meshCommands(stage int, ids []string, changed map[string]*wardenv1.SyncMesh, roles map[string]*wardenv1.SetRelayRole) error {
	for _, id := range ids {
		if role := roles[id]; role != nil {
			n, err := b.command(id, commandTTL, func(c *wardenv1.Command) { c.Body = &wardenv1.Command_SetRelayRole{SetRelayRole: role} })
			if err != nil {
				return err
			}
			b.add(stage, id, n)
			b.note(id, []string{fmt.Sprintf("Relay role: %t, %s", role.Enabled, quantity(len(role.Pairs), "pair"))}, nil)
		}
		if m := changed[id]; m != nil {
			n, err := b.command(id, commandTTL, func(c *wardenv1.Command) { c.Body = &wardenv1.Command_SyncMesh{SyncMesh: m} })
			if err != nil {
				return err
			}
			b.add(stage, id, n)
			b.note(id, []string{fmt.Sprintf("Update WireGuard, %s", quantity(len(m.GetPeers()), "peer"))}, nil)
		}
	}
	return nil
}

// meshIDs lists the servers either map touches.
func meshIDs(changed map[string]*wardenv1.SyncMesh, roles map[string]*wardenv1.SetRelayRole) []string {
	set := map[string]bool{}
	for id := range changed {
		set[id] = true
	}
	for id := range roles {
		set[id] = true
	}
	return slices.Sorted(maps.Keys(set))
}

func (b *builder) currentRules() ([]policy.Rule, error) {
	cur, open, err := b.current()
	if err != nil {
		return nil, err
	}
	return expectedRules(cur.Rules, open), nil
}

func (b *builder) pairRoute(params json.RawMessage) error {
	var p struct {
		ServerA  string   `json:"server_a"`
		ServerB  string   `json:"server_b"`
		Route    string   `json:"route"`
		RelayIDs []string `json:"relay_ids"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if p.Route != "auto" && p.Route != "direct" && p.Route != "relays" || p.ServerA == p.ServerB || len(p.RelayIDs) > 8 ||
		(p.Route == "relays") != (len(p.RelayIDs) > 0) {
		return invalid("Route or relay list is not valid")
	}
	for _, id := range []string{p.ServerA, p.ServerB} {
		if _, err := b.server(id); err != nil {
			return err
		}
	}
	for _, id := range p.RelayIDs {
		if _, err := b.server(id); err != nil {
			return err
		}
	}
	route := &routeEffect{p.ServerA, p.ServerB, p.Route, p.RelayIDs}
	b.plan.Effect.Route = route
	b.plan.Summary = fmt.Sprintf("Link %s: %s", b.names([]string{p.ServerA, p.ServerB}), p.Route)
	rules, err := b.currentRules()
	if err != nil {
		return err
	}
	if err := b.relayWarnings(); err != nil {
		return err
	}
	changed, roles, err := b.meshChanges(rules, rules, meshChange{route: route}, []string{p.ServerA, p.ServerB})
	if err != nil {
		return err
	}
	if len(meshIDs(changed, roles)) == 0 {
		return invalid("No server changes")
	}
	return b.meshCommands(0, meshIDs(changed, roles), changed, roles)
}

// relaySet changes the relay's role, its firewall and its peers' relay lists
// together. A relay is opened before peers learn of it, and leaves their lists
// before it is closed.
func (b *builder) relaySet(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		Enabled  bool   `json:"enabled"`
		MaxMbps  int    `json:"max_mbps"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if p.MaxMbps < 0 || p.MaxMbps > 100_000 {
		return invalid("Max_mbps is not valid")
	}
	v, err := b.server(p.ServerID)
	if err != nil {
		return err
	}
	if v.Status == store.ServerIsolated {
		return conflict("Server %s is isolated", v.Name)
	}
	busy, err := b.s.rolloutRunning(b.ctx)
	if err != nil {
		return err
	}
	if busy {
		return conflict("A firewall change or an update is already in progress")
	}
	relay := &store.Relay{ServerID: p.ServerID, Enabled: p.Enabled, MaxMbps: p.MaxMbps}
	rules, err := b.currentRules()
	if err != nil {
		return err
	}
	changed, roles, err := b.meshChanges(rules, rules, meshChange{relay: relay}, nil)
	if err != nil {
		return err
	}
	role := roles[p.ServerID]
	if role == nil {
		full, err := b.mesh(rules, meshChange{relay: relay})
		if err != nil {
			return err
		}
		_, relays, err := b.meshState(nil, relay)
		if err != nil {
			return err
		}
		role = relayRole(p.ServerID, full, relays)
	}
	delete(roles, p.ServerID)
	own := changed[p.ServerID]
	delete(changed, p.ServerID)

	next := b.fleet
	next.Servers = slices.Clone(b.fleet.Servers)
	for i := range next.Servers {
		if next.Servers[i].ID == p.ServerID {
			next.Servers[i].RelayPort = 0
			if p.Enabled {
				next.Servers[i].RelayPort = gateway.RelayPort
			}
		}
	}
	revision, err := b.s.nextRevision(b.ctx)
	if err != nil {
		return err
	}
	old, err := compile(b.fleet, rules, revision)
	if err != nil {
		return err
	}
	specs, err := compile(next, rules, revision)
	if err != nil {
		return err
	}
	if err := policy.CheckLockout(next, specs); err != nil {
		return invalid("This change would lock you out of admin access: %v", err)
	}
	relayStage, peerStage := 0, 1
	if !p.Enabled {
		relayStage, peerStage = 1, 0
		if len(meshIDs(changed, roles)) == 0 {
			relayStage = 0
		}
	}
	apply := func() error {
		if own != nil {
			if err := b.meshCommands(relayStage, []string{p.ServerID}, map[string]*wardenv1.SyncMesh{p.ServerID: own}, nil); err != nil {
				return err
			}
		}
		n, err := b.command(p.ServerID, commandTTL, func(c *wardenv1.Command) { c.Body = &wardenv1.Command_SetRelayRole{SetRelayRole: role} })
		if err != nil {
			return err
		}
		b.add(relayStage, p.ServerID, n)
		b.note(p.ServerID, []string{fmt.Sprintf("Relay role: %t, %s", role.Enabled, quantity(len(role.Pairs), "pair"))}, nil)
		n, err = b.command(p.ServerID, commandTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_ApplyFirewall{ApplyFirewall: &wardenv1.ApplyFirewall{
				Spec: specs[p.ServerID], ConfirmWithin: durationpb.New(b.s.cfg.ConfirmWithin)}}
		})
		if err != nil {
			return err
		}
		b.add(relayStage, p.ServerID, n)
		for _, d := range policy.Diff(next, old, specs) {
			if d.ServerID == p.ServerID {
				b.plan.Changes = append(b.plan.Changes, d)
			}
		}
		b.showSources([]string{p.ServerID}, specs)
		if err := b.showAdminChanges([]string{p.ServerID}, specs); err != nil {
			return err
		}
		return nil
	}
	peersPlan := func() error { return b.meshCommands(peerStage, meshIDs(changed, roles), changed, roles) }
	steps := []func() error{apply, peersPlan}
	if !p.Enabled {
		steps = []func() error{peersPlan, apply}
	}
	// Commands are numbered in the order their stages run.
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	b.plan.Confirm, b.plan.Effect.Relay = true, relay
	b.plan.Summary = fmt.Sprintf("Relay on %s: %t", v.Name, p.Enabled)
	return nil
}

func (b *builder) relayWarnings() error {
	relays, err := b.s.store.Relays(b.ctx)
	if err != nil {
		return err
	}
	for _, r := range relays {
		if r.Enabled && r.LoadMbps > relayBusy*relayLimit(r) {
			b.warn("warning", r.ServerID, "Relay "+b.servers[r.ServerID].Name+" has used over 80% of its limit")
		}
	}
	return nil
}

func lockoutReason(err error) string {
	var refused *policy.Error
	if errors.As(err, &refused) {
		return refused.Reason
	}
	return ""
}
