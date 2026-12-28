package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
)

func (b *builder) allowlistSet(params json.RawMessage) error {
	var p struct {
		Entries []struct {
			CIDR string `json:"cidr"`
			Note string `json:"note"`
		} `json:"entries"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if len(p.Entries) > 500 {
		return invalid("Too many items")
	}
	cidrs := map[string]bool{}
	var entries []store.AllowEntry
	for _, e := range p.Entries {
		x, err := gateway.ParsePrefix(e.CIDR)
		// A huge range would switch blocking off.
		if err != nil || x.Addr().Is4() && x.Bits() < 8 || x.Addr().Is6() && x.Bits() < 32 {
			return invalid("Address range %q is not valid", clean(e.CIDR, 50))
		}
		cidrs[x.String()] = true
		entries = append(entries, store.AllowEntry{CIDR: x.String(), Note: clean(e.Note, 200)})
	}
	old, err := b.s.store.Allowlist(b.ctx)
	if err != nil {
		return err
	}
	var added, removed []string
	before := map[string]bool{}
	for _, e := range old {
		before[e.CIDR] = true
		if !cidrs[e.CIDR] {
			removed = append(removed, e.CIDR)
		}
	}
	for _, c := range slices.Sorted(maps.Keys(cidrs)) {
		if !before[c] {
			added = append(added, c)
		}
	}
	// Agents also need the addresses nobody types in.
	for _, x := range slices.Concat(b.fleet.Hubs, b.fleet.Admins, b.fleet.Cloudflare) {
		cidrs[x.String()] = true
	}
	for _, v := range b.fleet.Servers {
		for _, x := range gateway.Addresses(v) {
			cidrs[x.String()] = true
		}
	}
	list := slices.Sorted(maps.Keys(cidrs))
	for _, v := range b.enrolled() {
		if err := b.single(v.ID, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_SyncAllowlist{SyncAllowlist: &wardenv1.SyncAllowlist{Cidrs: list}}
		}); err != nil {
			return err
		}
		b.note(v.ID, added, removed)
	}
	if len(b.plan.commands) == 0 {
		return invalid("No servers yet")
	}
	b.plan.Effect.Allowlist, b.plan.Effect.SetAllow = entries, true
	b.plan.Summary = fmt.Sprintf("Update allowlist: add %d, remove %d", len(added), len(removed))
	return nil
}

var (
	containerPattern = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
	unitPattern      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,200}\.(service|scope)$`)
	userPattern      = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	versionPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	idPattern        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// parseWorkload reads "container:<id>", "unit:<name>", "pid:<pid>:<ticks>", a
// bare container ID or a bare unit name.
func parseWorkload(s string) (*wardenv1.WorkloadRef, error) {
	kind, rest, ok := strings.Cut(s, ":")
	if !ok || (kind != "container" && kind != "unit" && kind != "pid") {
		kind, rest = "unit", s
		if containerPattern.MatchString(s) {
			kind = "container"
		}
	}
	switch {
	case kind == "container" && containerPattern.MatchString(rest):
		return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_ContainerId{ContainerId: rest}}, nil
	case kind == "unit" && unitPattern.MatchString(rest):
		return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_SystemdUnit{SystemdUnit: rest}}, nil
	case kind == "pid":
		pid, ticks, _ := strings.Cut(rest, ":")
		p, err1 := strconv.ParseUint(pid, 10, 32)
		t, err2 := strconv.ParseUint(ticks, 10, 64)
		if err1 == nil && err2 == nil && p > 1 {
			return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_Process{
				Process: &wardenv1.ProcessRef{Pid: uint32(p), StartTimeTicks: t}}}, nil
		}
	}
	return nil, invalid("Unknown workload")
}

func (b *builder) unfreeze(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		Workload string `json:"workload"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	w, err := parseWorkload(p.Workload)
	if err != nil {
		return err
	}
	// Recorded on approval, before the agent thaws anything the next event
	// could freeze again.
	b.plan.Effect.HoldFreeze = p.ServerID
	b.warn("info", p.ServerID, "Auto-freeze will pause on this server for 24 hours")
	return b.simple(p.ServerID, "Unfreeze "+clean(p.Workload, 100), func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_UnfreezeWorkload{UnfreezeWorkload: &wardenv1.UnfreezeWorkload{Workload: w}}
	})
}

// flexUint accepts a number or its decimal string: start times exceed what
// JavaScript holds exactly.
type flexUint uint64

func (f *flexUint) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseUint(strings.Trim(string(b), `"`), 10, 64)
	*f = flexUint(n)
	return err
}

func (b *builder) kill(params json.RawMessage) error {
	var p struct {
		ServerID   string   `json:"server_id"`
		PID        flexUint `json:"pid"`
		StartTicks flexUint `json:"start_ticks"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if p.PID < 2 || p.PID > 1<<31 || p.StartTicks == 0 {
		return invalid("Process is not valid")
	}
	return b.simple(p.ServerID, fmt.Sprintf("Force-stop process %d", p.PID), func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_KillProcess{KillProcess: &wardenv1.KillProcess{
			Process: &wardenv1.ProcessRef{Pid: uint32(p.PID), StartTimeTicks: uint64(p.StartTicks)}}}
	})
}

func (b *builder) restart(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		Unit     string `json:"unit"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if !unitPattern.MatchString(p.Unit) {
		return invalid("Unit name is not valid")
	}
	return b.simple(p.ServerID, "Restart "+p.Unit, func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RestartUnit{RestartUnit: &wardenv1.RestartUnit{Unit: p.Unit}}
	})
}

// isolatable checks the targets against the fleet: at most a third, rounded up,
// may be cut off at once, and never a hub.
func (b *builder) isolatable(ids []string) error {
	cut := map[string]bool{}
	for _, v := range b.order {
		if v.Status == store.ServerIsolated {
			cut[v.ID] = true
		}
	}
	for _, id := range ids {
		v, err := b.server(id)
		if err != nil {
			return err
		}
		if v.Status == store.ServerIsolated {
			return conflict("Server %s is already isolated", v.Name)
		}
		for _, f := range b.fleet.Servers {
			if f.ID != id {
				continue
			}
			for _, x := range gateway.Addresses(f) {
				if gateway.Overlaps(x, b.fleet.Hubs) {
					return forbidden("The hub cannot be isolated")
				}
			}
		}
		cut[id] = true
	}
	if limit := (len(b.enrolled()) + 2) / 3; len(cut) > limit {
		return forbidden("At most %s can be isolated at a time", quantity(limit, "server"))
	}
	return nil
}

func targets(params json.RawMessage) ([]string, error) {
	var p struct {
		ServerIDs []string `json:"server_ids"`
	}
	if err := decode(params, &p); err != nil {
		return nil, err
	}
	slices.Sort(p.ServerIDs)
	ids := slices.Compact(p.ServerIDs)
	if len(ids) == 0 || len(ids) > 100 {
		return nil, invalid("Select at least one server")
	}
	return ids, nil
}

func prefixStrings(list []netip.Prefix) []string {
	var out []string
	for _, p := range list {
		out = append(out, p.String())
	}
	return out
}

// peerCIDRs is what other servers block: never an address the hub or the
// administrators also use.
func (b *builder) peerCIDRs(serverID string) []string {
	keep := slices.Concat(b.fleet.Hubs, b.fleet.Admins)
	var out []string
	for _, f := range b.fleet.Servers {
		if f.ID == serverID {
			for _, x := range gateway.Addresses(f) {
				if !gateway.Overlaps(x, keep) {
					out = append(out, x.String())
				}
			}
		}
	}
	return out
}

func (b *builder) isolate(params json.RawMessage) error {
	ids, err := targets(params)
	if err != nil {
		return err
	}
	if err := b.isolatable(ids); err != nil {
		return err
	}
	if len(b.fleet.Hubs) == 0 {
		return conflict("The hub IP address is not configured, so isolating would cut off the hub too")
	}
	if len(b.fleet.Admins) == 0 {
		b.warn("danger", "", "No admin addresses set: after isolation only the provider console will still work")
	}
	for _, id := range ids {
		v := b.servers[id]
		if v.IsRelay {
			b.warn("danger", id, v.Name+" relays traffic for other servers")
		}
		if v.IsController {
			b.warn("danger", id, v.Name+" is a management server, so it will lose access to the others")
		}
		n, err := b.command(id, isolationTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_IsolateServer{IsolateServer: &wardenv1.IsolateServer{
				KeepHubCidrs: prefixStrings(b.fleet.Hubs), HubPort: b.s.cfg.HubPort,
				KeepAdminCidrs: prefixStrings(b.fleet.Admins), SshPort: uint32(v.SSHPort)}}
		})
		if err != nil {
			return err
		}
		b.add(0, id, n)
		b.note(id, []string{"Block all connections except the hub and admin SSH"}, nil)
	}
	for _, v := range b.enrolled() {
		if slices.Contains(ids, v.ID) || v.Status == store.ServerIsolated {
			continue
		}
		var lines []string
		for _, id := range ids {
			cidrs := b.peerCIDRs(id)
			if len(cidrs) == 0 {
				continue
			}
			n, err := b.command(v.ID, isolationTTL, func(c *wardenv1.Command) {
				c.Body = &wardenv1.Command_BlockIsolatedPeer{BlockIsolatedPeer: &wardenv1.BlockIsolatedPeer{ServerId: id, Cidrs: cidrs}}
			})
			if err != nil {
				return err
			}
			b.add(0, v.ID, n)
			lines = append(lines, "Block "+b.servers[id].Name+": "+strings.Join(cidrs, ", "))
		}
		if lines != nil {
			b.note(v.ID, lines, nil)
		}
	}
	if err := b.resyncMesh(ids, nil); err != nil {
		return err
	}
	b.plan.Effect.Isolate, b.plan.Effect.Blocked, b.plan.Effect.Reason = ids, ids, b.reason
	b.plan.Summary = "Isolate " + b.names(ids)
	return nil
}

func (b *builder) release(params json.RawMessage) error {
	ids, err := targets(params)
	if err != nil {
		return err
	}
	if b.reason == "" {
		return invalid("Lifting isolation needs a reason")
	}
	for _, id := range ids {
		v, err := b.server(id)
		if err != nil {
			return err
		}
		if v.Status != store.ServerIsolated {
			return conflict("Server %s is not isolated", v.Name)
		}
		n, err := b.command(id, isolationTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_ReleaseIsolation{ReleaseIsolation: &wardenv1.ReleaseIsolation{}}
		})
		if err != nil {
			return err
		}
		b.add(0, id, n)
		b.note(id, nil, []string{"Lift isolation"})
		b.warn("warning", id, "Build a new machine instead of reusing "+v.Name)
	}
	for _, v := range b.enrolled() {
		if slices.Contains(ids, v.ID) {
			continue
		}
		for _, id := range ids {
			n, err := b.command(v.ID, isolationTTL, func(c *wardenv1.Command) {
				c.Body = &wardenv1.Command_ReleaseIsolatedPeer{ReleaseIsolatedPeer: &wardenv1.ReleaseIsolatedPeer{ServerId: id}}
			})
			if err != nil {
				return err
			}
			b.add(0, v.ID, n)
		}
		b.note(v.ID, nil, []string{"Unblock " + b.names(ids)})
	}
	if err := b.resyncMesh(nil, ids); err != nil {
		return err
	}
	b.plan.Effect.Release, b.plan.Effect.Reason = ids, b.reason
	b.plan.Summary = "Lift isolation of " + b.names(ids)
	return nil
}

// resyncMesh takes isolated servers out of everyone's mesh, or puts released
// ones back.
func (b *builder) resyncMesh(isolate, release []string) error {
	rules, err := b.currentRules()
	if err != nil {
		return err
	}
	cut := b.cut()
	for _, id := range isolate {
		cut[id] = true
	}
	for _, id := range release {
		delete(cut, id)
	}
	changed, roles, err := b.meshChanges(rules, rules, meshChange{cut: cut}, nil)
	if err != nil {
		return err
	}
	for _, id := range isolate {
		delete(changed, id)
		delete(roles, id)
	}
	return b.meshCommands(0, meshIDs(changed, roles), changed, roles)
}

func (s *Service) appSecMode(ctx context.Context, serverID string) (string, error) {
	raw, _, err := s.store.ServerState(ctx, serverID, "appsec")
	if errors.Is(err, store.ErrNotFound) {
		return "off", nil
	}
	var mode string
	if err == nil {
		err = json.Unmarshal(raw, &mode)
	}
	if err != nil {
		return "", fmt.Errorf("read appsec mode: %w", err)
	}
	return mode, nil
}

var appSecModes = map[string]wardenv1.AppSecMode{
	"off": wardenv1.AppSecMode_APP_SEC_MODE_OFF, "log": wardenv1.AppSecMode_APP_SEC_MODE_LOG,
	"block": wardenv1.AppSecMode_APP_SEC_MODE_BLOCK,
}

func (b *builder) appSec(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		Mode     string `json:"mode"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	mode, ok := appSecModes[p.Mode]
	if !ok {
		return invalid("Mode must be off, log or block")
	}
	current, err := b.s.appSecMode(b.ctx, p.ServerID)
	if err != nil {
		return err
	}
	if current == "off" && p.Mode == "block" {
		b.warn("warning", p.ServerID, "Run log mode first to see which requests would be blocked")
	}
	b.plan.Effect.AppSec = p.Mode
	return b.simple(p.ServerID, "Web request filter: "+p.Mode, func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_SetAppSec{SetAppSec: &wardenv1.SetAppSec{Mode: mode}}
	})
}

func (b *builder) agentUpdate(params json.RawMessage) error {
	var p struct {
		ServerIDs []string `json:"server_ids"`
		Version   string   `json:"version"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if b.s.cfg.Releases == nil {
		return unavailable("The release source is not configured")
	}
	if !versionPattern.MatchString(p.Version) || len(p.ServerIDs) == 0 || len(p.ServerIDs) > 100 {
		return invalid("Version or server list is not valid")
	}
	busy, err := b.s.rolloutRunning(b.ctx)
	if err != nil {
		return err
	}
	if busy {
		return conflict("Do not update the agent while the firewall is changing")
	}
	slices.Sort(p.ServerIDs)
	ids := slices.Compact(p.ServerIDs)
	releases := map[string]*wardenv1.UpdateAgent{}
	for i, id := range ids {
		v, err := b.server(id)
		if err != nil {
			return err
		}
		var host struct {
			Arch string `json:"arch"`
		}
		if json.Unmarshal(v.Host, &host) != nil || host.Arch != "amd64" && host.Arch != "arm64" {
			return conflict("The architecture of server %s is unknown, so no update can be chosen", v.Name)
		}
		release := releases[host.Arch]
		if release == nil {
			if release, err = b.s.cfg.Releases(b.ctx, p.Version, host.Arch); err != nil {
				return unavailable("Could not fetch the release")
			}
			releases[host.Arch] = release
		}
		n, err := b.command(id, commandTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdateAgent{UpdateAgent: proto.CloneOf(release)}
		})
		if err != nil {
			return err
		}
		b.add(stageOf(i, len(ids)), id, n)
		b.note(id, []string{"Agent " + p.Version}, []string{"Agent " + v.AgentVersion})
	}
	b.plan.Summary = "Update agent " + p.Version + " cho " + b.names(ids)
	return nil
}
