package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// showSources adds to each server's changes the concrete addresses the ruleset
// lets in, so that the person sees what is opened and not only rule names.
func (b *builder) showSources(targets []string, specs map[string]*wardenv1.FirewallSpec) {
	for _, id := range targets {
		var lines []string
		for _, r := range specs[id].GetRules() {
			var ports []string
			for _, p := range r.GetPorts() {
				if p.GetLast() > p.GetFirst() {
					ports = append(ports, fmt.Sprintf("%d-%d", p.GetFirst(), p.GetLast()))
				} else {
					ports = append(ports, fmt.Sprint(p.GetFirst()))
				}
			}
			protocol := strings.ToLower(strings.TrimPrefix(r.GetProtocol().String(), "PROTOCOL_"))
			lines = append(lines, "Port "+strings.Join(ports, ",")+"/"+protocol+" open to: "+strings.Join(r.GetSourceCidrs(), ", "))
		}
		if from := specs[id].GetProtected().GetControllerCidrs(); len(from) > 0 {
			lines = append(lines, "Keep SSH for management servers from: "+strings.Join(from, ", "))
		}
		if len(lines) == 0 {
			continue
		}
		i := slices.IndexFunc(b.plan.Changes, func(d policy.ServerDiff) bool { return d.ServerID == id })
		if i < 0 {
			b.note(id, lines, nil)
			continue
		}
		b.plan.Changes[i].Added = append(b.plan.Changes[i].Added, lines...)
	}
}

// showAdminChanges says which administrator addresses a ruleset replaces on a
// server. The policy difference cannot: both its sides are compiled from the
// settings of now, so the old list is the one the server reports.
func (b *builder) showAdminChanges(targets []string, specs map[string]*wardenv1.FirewallSpec) error {
	states, err := b.s.store.ServerFirewalls(b.ctx)
	if err != nil {
		return err
	}
	for _, id := range targets {
		var before []string
		if i := slices.IndexFunc(states, func(f store.ServerFirewall) bool { return f.ServerID == id }); i >= 0 {
			spec := new(wardenv1.FirewallSpec)
			if proto.Unmarshal(states[i].Spec, spec) == nil {
				before = spec.GetProtected().GetAdminCidrs()
			}
		}
		after := specs[id].GetProtected().GetAdminCidrs()
		if slices.Equal(before, after) {
			continue
		}
		list := func(l []string) string {
			if len(l) == 0 {
				return "none"
			}
			return strings.Join(l, ", ")
		}
		line := "Admin addresses (SSH, never banned): before " + list(before) + "; after " + list(after)
		i := slices.IndexFunc(b.plan.Changes, func(d policy.ServerDiff) bool { return d.ServerID == id })
		if i < 0 {
			b.note(id, []string{line}, nil)
			continue
		}
		b.plan.Changes[i].Added = append(b.plan.Changes[i].Added, line)
	}
	return nil
}

func (b *builder) isolated() []string {
	var out []string
	for _, v := range b.order {
		if v.Status == store.ServerIsolated {
			out = append(out, v.ID)
		}
	}
	return out
}

// blockPeers tells a server to drop everything from the isolated ones.
func (b *builder) blockPeers(stage int, serverID string, isolated []string) error {
	var lines []string
	for _, id := range isolated {
		cidrs := b.peerCIDRs(id)
		if id == serverID || len(cidrs) == 0 {
			continue
		}
		n, err := b.command(serverID, isolationTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_BlockIsolatedPeer{BlockIsolatedPeer: &wardenv1.BlockIsolatedPeer{ServerId: id, Cidrs: cidrs}}
		})
		if err != nil {
			return err
		}
		b.add(stage, serverID, n)
		lines = append(lines, "Blocks for "+b.servers[id].Name+", which is isolated: "+strings.Join(cidrs, ", "))
	}
	if lines != nil {
		b.note(serverID, lines, nil)
	}
	return nil
}

// blockedState is the server state holding, per isolated server, when this one
// last confirmed blocking it.
const blockedState = "blocked_peers"

func (s *Service) recordBlocked(ctx context.Context, serverID string, isolated []string) error {
	blocked := map[string]time.Time{}
	if err := s.state(ctx, serverID, blockedState, &blocked); err != nil {
		return err
	}
	for _, id := range isolated {
		blocked[id] = s.now()
	}
	raw, err := json.Marshal(blocked)
	if err == nil {
		err = s.store.SetServerState(ctx, serverID, blockedState, raw)
	}
	if err != nil {
		return fmt.Errorf("store blocked peers: %w", lookup(err))
	}
	return nil
}

// uncovered names the servers that have not confirmed blocking an isolated one,
// such as those added since.
func (s *Service) uncovered(ctx context.Context, servers []store.Server) ([]string, error) {
	active, err := s.store.Isolations(ctx, true, store.PageRequest{Limit: store.MaxLimit})
	if err != nil || len(active.Items) == 0 {
		return nil, err
	}
	names := map[string]string{}
	for _, v := range servers {
		names[v.ID] = v.Name
	}
	var out []string
	for _, v := range servers {
		if v.Status == store.ServerPending || v.Status == store.ServerIsolated {
			continue
		}
		blocked := map[string]time.Time{}
		if err := s.state(ctx, v.ID, blockedState, &blocked); err != nil {
			return nil, err
		}
		for _, iso := range active.Items {
			if at, ok := blocked[iso.ServerID]; !ok || at.Before(iso.StartedAt.Truncate(time.Millisecond)) {
				out = append(out, "Server "+v.Name+" does not yet block isolated server "+names[iso.ServerID]+": apply the firewall again")
			}
		}
	}
	return out, nil
}
