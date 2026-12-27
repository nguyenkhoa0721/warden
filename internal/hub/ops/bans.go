package ops

import (
	"context"
	"net/netip"
	"time"

	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
)

func banView(b store.Ban) Ban {
	return Ban{ID: b.ID, CIDR: b.CIDR, Reason: b.Reason, Origin: b.Origin, ServerID: b.ServerID,
		CreatedAt: b.CreatedAt, ExpiresAt: b.ExpiresAt}
}

// Bans lists bans.
func (s *Service) Bans(ctx context.Context, a Actor, p store.PageRequest) (List[Ban], error) {
	out := List[Ban]{Items: []Ban{}}
	if err := reader(a, "list_bans"); err != nil {
		return out, err
	}
	page, err := s.store.Bans(ctx, p)
	if err != nil {
		return out, lookup(err)
	}
	servers, err := s.store.Servers(ctx)
	if err != nil {
		return out, lookup(err)
	}
	for _, b := range page.Items {
		// A scoped client sees what its own servers reported.
		if a.scoped() && (b.ServerID == "" || !a.sees(b.ServerID)) {
			continue
		}
		v := banView(b)
		if needsApprovalToLift(b) {
			if err := s.showHolders(ctx, &v, servers); err != nil {
				return out, err
			}
		}
		out.Items = append(out.Items, v)
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// ban stores a ban and sends it out. The caller has authorized it.
func (s *Service) ban(ctx context.Context, a Actor, source netip.Prefix, reason, origin string, d time.Duration) (BanResult, error) {
	var out BanResult
	if d <= 0 || d > gateway.MaxBanDuration {
		return out, invalid("Ban duration is not valid")
	}
	protected, err := s.gw.Protected(ctx)
	if err != nil {
		return out, err
	}
	if gateway.Overlaps(source, protected) {
		return out, forbidden("This address is protected and cannot be banned")
	}
	if err := s.withinCoverage(ctx, source); err != nil {
		return out, err
	}
	if err := s.audit(ctx, a, "ban.add", source.String(), reason); err != nil {
		return out, err
	}
	b, _, err := s.store.AddBan(ctx, store.Ban{CIDR: source.String(), Reason: clean(reason, 200), Origin: origin,
		ExpiresAt: s.now().Add(d)})
	if err != nil {
		return out, lookup(err)
	}
	s.gw.ShareBan(ctx, b)
	out.Ban = banView(b)
	servers, err := s.store.Servers(ctx)
	if err != nil {
		return out, err
	}
	for _, v := range servers {
		if v.Status != store.ServerPending && v.FirewallMode != "enforce" && a.sees(v.ID) {
			out.ObservingServerIDs = append(out.ObservingServerIDs, v.ID)
		}
	}
	return out, nil
}

// What an agent lets bans without an approval cover together; see
// agent/firewall.
const (
	maxBannedAddrs4  = 1 << 20
	maxBannedBlocks6 = 4096
)

// withinCoverage refuses a ban that agents would refuse for covering too much.
func (s *Service) withinCoverage(ctx context.Context, add netip.Prefix) error {
	active, err := s.store.ActiveBans(ctx)
	if err != nil {
		return lookup(err)
	}
	var list []netip.Prefix
	for _, b := range active {
		// Approved ones do not count against what agents take without one.
		if p, err := gateway.ParsePrefix(b.CIDR); err == nil && !gateway.NeedsApproval(p) {
			// One already listed is only being renewed.
			if p == add {
				return nil
			}
			list = append(list, p)
		}
	}
	if !covers(append(list, add)) {
		return invalid("The active bans already cover the maximum (1,048,576 IPv4 addresses or 4,096 IPv6 /48 ranges): lift some first")
	}
	return nil
}

// covers reports whether the bans stay within what agents take.
func covers(list []netip.Prefix) bool {
	addrs4 := 0
	blocks6 := map[netip.Prefix]bool{}
	for _, p := range list {
		if p.Addr().Is4() {
			addrs4 += 1 << (32 - p.Bits())
		} else if block, err := p.Addr().Prefix(48); err == nil {
			blocks6[block] = true
		}
	}
	return addrs4 <= maxBannedAddrs4 && len(blocks6) <= maxBannedBlocks6
}

// AddBan blocks a source on every server that enforces.
func (s *Service) AddBan(ctx context.Context, a Actor, cidr, reason string, d time.Duration) (BanResult, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return BanResult{}, err
	}
	p, err := gateway.ParsePrefix(cidr)
	if err != nil || p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 32 {
		return BanResult{}, invalid("Address or range is not valid")
	}
	if gateway.NeedsApproval(p) {
		return BanResult{}, approvalNeeded("A range wider than /24 (IPv4) or /48 (IPv6), or a private address, needs approval with a passkey")
	}
	return s.ban(ctx, a, p, reason, "manual", d)
}

// RemoveBan lifts a ban.
func (s *Service) RemoveBan(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	found, err := s.store.BanByID(ctx, id)
	if err != nil {
		return lookup(err)
	}
	if needsApprovalToLift(found) {
		return approvalNeeded("This ban was approved by a person, approval is needed to lift it")
	}
	if err := s.audit(ctx, a, "ban.remove", id, ""); err != nil {
		return err
	}
	b, err := s.store.RemoveBan(ctx, id)
	if err != nil {
		return lookup(err)
	}
	return s.gw.LiftBan(ctx, b)
}

// ResumeBans restarts redistribution after a ban storm paused it.
func (s *Service) ResumeBans(ctx context.Context, a Actor) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if err := s.audit(ctx, a, "bans.resume", "", ""); err != nil {
		return err
	}
	return s.gw.ResumeBans(ctx)
}

// Allowlist lists the addresses that are never banned. It is changed through
// the allowlist.set approval.
func (s *Service) Allowlist(ctx context.Context, a Actor) ([]store.AllowEntry, error) {
	if err := reader(a, "list_bans"); err != nil {
		return nil, err
	}
	if a.scoped() {
		return nil, forbidden("A client limited to some servers cannot read the system-wide list")
	}
	return s.store.Allowlist(ctx)
}
