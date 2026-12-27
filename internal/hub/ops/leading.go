package ops

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

// notFollowing lists the servers whose agent last accepted an older term than
// this hub's, and so ignores it: those that can be told to follow from here,
// and those that were never given this hub's keys. A standby leads nobody.
func (s *Service) notFollowing(ctx context.Context, servers []store.Server) (can, cannot []store.Server, err error) {
	term, standby, err := s.gw.Leadership(ctx)
	if err != nil || standby {
		return nil, nil, err
	}
	connected := s.gw.Connected()
	for _, v := range servers {
		if v.Status == store.ServerPending {
			continue
		}
		var accepted uint64
		if err := s.state(ctx, v.ID, gateway.StateAgentTerm, &accepted); err != nil {
			return nil, nil, err
		}
		if accepted == 0 || accepted >= term {
			continue
		}
		var trusted string
		if err := s.state(ctx, v.ID, gateway.StateTrustedHub, &trusted); err != nil {
			return nil, nil, err
		}
		// An agent only dials hubs it was told of, so one that is connected
		// knows this one. Otherwise the record of trust_standby decides.
		if trusted != "" || slices.Contains(connected, v.ID) {
			can = append(can, v)
		} else {
			cannot = append(cannot, v)
		}
	}
	return can, cannot, nil
}

// hubLead asks servers that missed a takeover to follow this hub.
func (b *builder) hubLead(params json.RawMessage) error {
	var p struct {
		ServerIDs []string `json:"server_ids"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if len(p.ServerIDs) > 500 {
		return ErrInvalid
	}
	can, cannot, err := b.s.notFollowing(b.ctx, b.enrolled())
	if err != nil {
		return err
	}
	targets := can
	if len(p.ServerIDs) > 0 {
		targets = nil
		for _, id := range p.ServerIDs {
			v, err := b.server(id)
			if err != nil {
				return err
			}
			is := func(x store.Server) bool { return x.ID == id }
			switch {
			case slices.ContainsFunc(cannot, is):
				return conflict("Server %s has never been told to trust this hub (trust_standby), so it cannot be led from here: reinstall the agent with a new enrollment command", v.Name)
			case !slices.ContainsFunc(can, is):
				return invalid("Server %s already follows this hub", v.Name)
			}
			if !slices.ContainsFunc(targets, is) {
				targets = append(targets, v)
			}
		}
	}
	if len(targets) == 0 {
		return conflict("No server needs this hub and can take it")
	}
	if len(targets) > signer.MaxPayloads {
		targets = targets[:signer.MaxPayloads]
		b.warn("warning", "", "Only some servers can be signed at a time: approve again for the rest")
	}
	var names []string
	for _, v := range targets {
		n, err := b.command(v.ID, isolationTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_AssumeLeadership{AssumeLeadership: &wardenv1.AssumeLeadership{
				Term: b.term, HubId: b.s.gw.HubID()}}
		})
		if err != nil {
			return err
		}
		b.add(0, v.ID, n)
		b.note(v.ID, []string{"Accept hub " + b.s.gw.HubID() + " as primary hub"}, nil)
		names = append(names, v.Name)
	}
	b.plan.Summary = "Let servers accept this hub: " + strings.Join(names, ", ")
	return nil
}
