package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
)

const (
	// MaxBanDuration is the longest a ban lasts.
	MaxBanDuration = 7 * 24 * time.Hour

	banWindow         = 5 * time.Minute
	banStormLimit     = 200
	banPerServerLimit = 100
	maxBanReport      = 1000
	banChunk          = 1000

	// What an agent takes without an approval; see agent/firewall.
	minAutomaticBits4 = 24
	minAutomaticBits6 = 48

	settingBansPaused = "internal.bans.paused_since"

	originCommunity = "community"
	originCrowdSec  = "crowdsec"
)

// NeedsApproval reports whether agents refuse to ban p unless a person signed
// for it: a wide range, or a private address.
func NeedsApproval(p netip.Prefix) bool {
	a := p.Addr()
	return a.Is4() && p.Bits() < minAutomaticBits4 || a.Is6() && p.Bits() < minAutomaticBits6 ||
		a.IsPrivate() || a.IsLinkLocalUnicast()
}

// oneSource reports whether p is narrow enough for one server's word to block
// it everywhere: an IPv4 address, or at most the IPv6 /64 one client holds.
func oneSource(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() == 32
	}
	return p.Bits() >= 64
}

// BansPaused returns when automatic redistribution stopped, or zero.
func (g *Gateway) BansPaused(ctx context.Context) (time.Time, error) {
	var at time.Time
	b, err := g.store.Setting(ctx, settingBansPaused)
	if errors.Is(err, store.ErrNotFound) {
		return at, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &at)
	}
	return at, err
}

// ResumeBans restarts redistribution after a person has looked.
func (g *Gateway) ResumeBans(ctx context.Context) error {
	g.banMu.Lock()
	g.banWindow = nil
	clear(g.banPerServer)
	g.banMu.Unlock()
	if err := g.store.DeleteSetting(ctx, settingBansPaused); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	for _, id := range g.Connected() {
		g.syncBans(ctx, id)
	}
	return nil
}

func recent(list []time.Time, now time.Time, window time.Duration) []time.Time {
	return slices.DeleteFunc(list, func(t time.Time) bool { return now.Sub(t) >= window })
}

func (g *Gateway) banReport(ctx context.Context, serverID string, report *wardenv1.BanReport) {
	protected, err := g.Protected(ctx)
	if err != nil {
		g.log.Error("check reported bans", "server_id", serverID, "error", err)
		return
	}
	fleet, _, err := g.Fleet(ctx)
	if err != nil {
		g.log.Error("check reported bans", "server_id", serverID, "error", err)
		return
	}
	active, err := g.store.ActiveBans(ctx)
	if err != nil {
		g.log.Error("read bans", "error", err)
		return
	}
	// Agents send what they enforce on every connection, which may be before
	// they have heard that a person lifted it.
	lifted, err := g.lifted(ctx)
	if err != nil {
		g.log.Error("read lifted bans", "error", err)
		return
	}
	known := map[string]bool{}
	for _, b := range active {
		known[b.CIDR] = true
	}
	now := g.now()
	var fresh []*wardenv1.Ban
	bans := report.GetBans()
	for _, b := range bans[:min(len(bans), maxBanReport)] {
		p, err := ParsePrefix(b.GetCidr())
		// A blocklist naming a server says nothing about what it did to
		// this one; a local decision does.
		if err == nil && p.IsSingleIP() && b.GetOrigin() != originCommunity && b.GetExpiresAt().AsTime().After(g.now()) {
			for _, peer := range peersAt(fleet, serverID, p.Addr()) {
				g.peerBanned(ctx, serverID, fleet, peer, b)
			}
		}
		// A blocklist is never passed on: every server's CrowdSec gets it for
		// itself, and the agent's word that a ban is from one is worth nothing.
		if err != nil || b.GetOrigin() == originCommunity || !oneSource(p) || NeedsApproval(p) || Overlaps(p, protected) {
			continue
		}
		expires := b.GetExpiresAt().AsTime()
		if b.GetExpiresAt() == nil || !expires.After(now.Add(time.Minute)) || known[p.String()] {
			continue
		}
		// A repeat of what was lifted ends no later than that did; a later
		// end is a new decision.
		if until, ok := lifted[p.String()]; ok && !expires.After(until.Add(time.Minute)) {
			continue
		}
		if expires.After(now.Add(MaxBanDuration)) {
			expires = now.Add(MaxBanDuration)
		}
		if !g.countBan(ctx, serverID, now) {
			continue
		}
		known[p.String()] = true
		saved, created, err := g.store.AddBan(ctx, store.Ban{
			CIDR: p.String(), Reason: clip(b.GetReason(), 200), Origin: originCrowdSec, ServerID: serverID, ExpiresAt: expires,
		})
		if err != nil {
			g.log.Error("store ban", "server_id", serverID, "error", err)
			continue
		}
		if created {
			fresh = append(fresh, banMessage(saved))
			g.changed("ban", saved.ID)
		}
	}
	paused, err := g.BansPaused(ctx)
	if err != nil || !paused.IsZero() || len(fresh) == 0 {
		return
	}
	for _, id := range g.Connected() {
		if id != serverID {
			g.sendBans(ctx, id, fresh, nil)
		}
	}
}

// countBan applies the storm limits to one new automatic ban and reports
// whether to take it.
func (g *Gateway) countBan(ctx context.Context, serverID string, now time.Time) bool {
	g.banMu.Lock()
	defer g.banMu.Unlock()
	own := recent(g.banPerServer[serverID], now, banWindow)
	// One server alone can never trip the pause for everyone.
	if len(own) >= banPerServerLimit {
		g.banPerServer[serverID] = own
		return false
	}
	g.banPerServer[serverID] = append(own, now)
	g.banWindow = recent(g.banWindow, now, banWindow)
	if len(g.banWindow) <= banStormLimit {
		g.banWindow = append(g.banWindow, now)
	}
	if len(g.banWindow) <= banStormLimit {
		return true
	}
	if at, err := g.BansPaused(ctx); err == nil && at.IsZero() {
		b, _ := json.Marshal(now)
		if err := g.store.SetSetting(ctx, settingBansPaused, b); err != nil {
			g.log.Error("pause ban sharing", "error", err)
		}
		g.audit(ctx, "bans.pause", "", "more than 200 new automatic bans in 5 minutes")
		g.notify(ctx, Notification{Kind: "bans_paused", Severity: wardenv1.Severity_SEVERITY_HIGH,
			Title: "Automatic ban sharing paused: more than 200 new IPs in 5 minutes"})
	}
	return true
}

func banMessage(b store.Ban) *wardenv1.Ban {
	return &wardenv1.Ban{Cidr: b.CIDR, ExpiresAt: timestamppb.New(b.ExpiresAt), Reason: b.Reason, Origin: b.Origin}
}

// sendBans queues additions and removals for one server.
func (g *Gateway) sendBans(ctx context.Context, serverID string, add []*wardenv1.Ban, remove []string) {
	for len(add) > 0 || len(remove) > 0 {
		sync := &wardenv1.SyncBans{Add: add[:min(len(add), banChunk)], RemoveCidrs: remove[:min(len(remove), banChunk)]}
		add, remove = add[len(sync.Add):], remove[len(sync.RemoveCidrs):]
		if _, err := g.Dispatch(ctx, "", serverID, "shared bans", func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_SyncBans{SyncBans: sync}
		}); err != nil {
			g.log.Warn("queue bans", "server_id", serverID, "error", err)
			return
		}
	}
}

// syncBans brings a newly connected server up to date. It only adds: replacing
// the list would drop bans the server decided and has not yet reported.
func (g *Gateway) syncBans(ctx context.Context, serverID string) {
	active, err := g.store.ActiveBans(ctx)
	if err != nil {
		g.log.Error("read bans", "error", err)
		return
	}
	paused, err := g.BansPaused(ctx)
	if err != nil {
		g.log.Error("read ban pause", "error", err)
		return
	}
	// A ban older than a server must not reach the others once it has that
	// address.
	protected, err := g.Protected(ctx)
	if err != nil {
		g.log.Error("read protected addresses", "error", err)
		return
	}
	var add []*wardenv1.Ban
	for _, b := range active {
		p, err := ParsePrefix(b.CIDR)
		// What an agent would refuse from this command goes by approval.
		if err != nil || Overlaps(p, protected) || NeedsApproval(p) {
			continue
		}
		reported := b.ServerID != ""
		// Blocklist entries and ranges stored by an older hub stay where they
		// were decided.
		if b.Origin == originCommunity || reported && !oneSource(p) {
			continue
		}
		if reported && !paused.IsZero() && !b.CreatedAt.Before(paused) {
			continue
		}
		add = append(add, banMessage(b))
	}
	g.sendBans(ctx, serverID, add, nil)
}

// ShareBan sends a ban a person or AI made to every connected server.
func (g *Gateway) ShareBan(ctx context.Context, b store.Ban) {
	for _, id := range g.Connected() {
		g.sendBans(ctx, id, []*wardenv1.Ban{banMessage(b)}, nil)
	}
	g.changed("ban", b.ID)
}

const (
	settingLifted = "internal.bans.lifted"
	maxLifted     = 2000
)

// lifted returns the removed bans that may still be enforced somewhere, with
// when they would have ended.
func (g *Gateway) lifted(ctx context.Context) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	b, err := g.store.Setting(ctx, settingLifted)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return nil, fmt.Errorf("read lifted bans: %w", err)
	}
	maps.DeleteFunc(out, func(_ string, until time.Time) bool { return !until.After(g.now()) })
	return out, nil
}

func (g *Gateway) rememberLifted(ctx context.Context, ban store.Ban) error {
	g.banMu.Lock()
	defer g.banMu.Unlock()
	lifted, err := g.lifted(ctx)
	if err != nil {
		return err
	}
	if len(lifted) < maxLifted {
		lifted[ban.CIDR] = ban.ExpiresAt
	}
	b, err := json.Marshal(lifted)
	if err == nil {
		err = g.store.SetSetting(ctx, settingLifted, b)
	}
	if err != nil {
		return fmt.Errorf("store lifted bans: %w", err)
	}
	return nil
}

// LiftBan queues the removal for every server, connected or not.
func (g *Gateway) LiftBan(ctx context.Context, b store.Ban) error {
	if err := g.rememberLifted(ctx, b); err != nil {
		return err
	}
	servers, err := g.store.Servers(ctx)
	if err != nil {
		return err
	}
	for _, s := range servers {
		if s.Status != store.ServerPending {
			g.sendBans(ctx, s.ID, nil, []string{b.CIDR})
		}
	}
	g.changed("ban", b.ID)
	return nil
}

// banCounts says what an agent did not do of a change to its bans. Only
// sync_bans results carry these counts.
func (g *Gateway) banCounts(ctx context.Context, serverID string, output []byte) {
	var v struct {
		KeptApproved uint32 `json:"kept_approved"`
		OverBudget   uint32 `json:"over_budget"`
	}
	if json.Unmarshal(output, &v) != nil {
		return
	}
	for _, c := range []struct {
		n           uint32
		kind, title string
	}{
		{v.KeptApproved, "bans.kept_approved", "this ban was approved by a person, approval is needed to lift it"},
		{v.OverBudget, "bans.over_budget", "the automatic ban limit is reached, new bans are refused"},
	} {
		if c.n == 0 {
			continue
		}
		title := fmt.Sprintf("Server %s: %d %s", g.Named(ctx, serverID), c.n, c.title)
		g.audit(ctx, c.kind, serverID, title)
		g.notify(ctx, Notification{Kind: "bans_kept", Severity: wardenv1.Severity_SEVERITY_HIGH, ServerID: serverID, Title: title})
	}
}

func (g *Gateway) audit(ctx context.Context, action, target, detail string) {
	if _, err := g.store.AppendAudit(ctx, store.AuditEntry{
		ActorType: store.ActorHub, Actor: g.cfg.HubID, Action: action, Target: g.Named(ctx, target), Detail: detail,
	}); err != nil {
		g.log.Error("append audit", "error", err)
	}
}
