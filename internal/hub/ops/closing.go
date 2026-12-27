package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/policy"
)

// shortObservation is how long a server is watched before what was seen of it
// can be trusted to say what it needs.
const shortObservation = 24 * time.Hour

// listeners are the sockets of a server that something outside it can reach,
// as the server last reported them.
func (s *Service) listeners(ctx context.Context, serverID string) []policy.Listener {
	var ports []gateway.Port
	b, _, err := s.store.ServerState(ctx, serverID, "ports")
	if err != nil || json.Unmarshal(b, &ports) != nil {
		return nil
	}
	var out []policy.Listener
	for _, p := range ports {
		if a, err := netip.ParseAddr(p.Address); err == nil && a.Unmap().IsLoopback() || p.Port == 0 || p.Port > 65535 {
			continue
		}
		name := p.Container
		if name == "" {
			name = p.Process
		}
		out = append(out, policy.Listener{Protocol: strings.ToLower(p.Protocol), Port: uint16(p.Port), Name: clean(name, 64)})
	}
	return out
}

// closingWarnings adds what the new rulesets would cut off and which of the
// servers have not been watched long enough to know.
func (s *Service) closingWarnings(ctx context.Context, targets []string, old, next map[string]*wardenv1.FirewallSpec,
	fleet policy.Fleet, out *[]policy.Warning) error {
	fleet.Servers = slices.DeleteFunc(slices.Clone(fleet.Servers), func(v policy.Server) bool { return !slices.Contains(targets, v.ID) })
	listening := map[string][]policy.Listener{}
	for _, v := range fleet.Servers {
		listening[v.ID] = s.listeners(ctx, v.ID)
	}
	// Everything that arrived, blocked or not: under observation that is all.
	seen, err := s.observations(ctx, targets)
	if err != nil {
		return err
	}
	// The dangers go first: a long list of lesser warnings must not bury them.
	*out = append(policy.Closing(fleet, old, next, listening, seen), *out...)
	for _, v := range fleet.Servers {
		if next[v.ID].GetMode() != wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
			continue
		}
		server, err := s.store.Server(ctx, v.ID)
		if err != nil {
			return lookup(err)
		}
		if age := s.now().Sub(server.CreatedAt); age < shortObservation {
			long := quantity(int(age.Hours()), "hour")
			if age < time.Hour {
				long = quantity(max(int(age.Minutes()), 0), "minute")
			}
			*out = append(*out, policy.Warning{Level: "warning", ServerID: v.ID, Reason: policy.ReasonShortObservation,
				Text: fmt.Sprintf("%s has only been observed for %s, not enough to trust: there may still be connections not seen yet", v.Name, long)})
		}
	}
	return nil
}
