package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/policy"
	"warden/internal/signer"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// banEffect is the approved ban the hub records when the change starts.
type banEffect struct {
	ID        string    `json:"id,omitempty"` // set once the ban is recorded
	CIDR      string    `json:"cidr"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// banHolders is which servers an approved ban is on. Only a person's key
// reaches them, so the hub has to know whom it still has to ask.
type banHolders struct {
	// Servers were sent the ban; true once they confirmed it. One leaves the
	// map only when it confirms the removal.
	Servers  map[string]bool `json:"servers"`
	Removing bool            `json:"removing"`
}

func banKey(id string) string { return "internal.ban." + id }

func (s *Service) holders(ctx context.Context, id string) (banHolders, error) {
	h := banHolders{}
	raw, err := s.store.Setting(ctx, banKey(id))
	switch {
	case errors.Is(err, store.ErrNotFound):
		err = nil
	case err == nil:
		err = json.Unmarshal(raw, &h)
	}
	if err != nil {
		return h, fmt.Errorf("read ban servers: %w", err)
	}
	if h.Servers == nil {
		h.Servers = map[string]bool{}
	}
	return h, nil
}

func (s *Service) saveHolders(ctx context.Context, id string, h banHolders) error {
	raw, err := json.Marshal(h)
	if err == nil {
		err = s.store.SetSetting(ctx, banKey(id), raw)
	}
	if err != nil {
		return fmt.Errorf("store ban servers: %w", err)
	}
	s.changed("ban", id)
	return nil
}

// banSent records an approved change of bans before any server answers.
func (s *Service) banSent(ctx context.Context, st *opState) error {
	e := st.Effect
	id := e.LiftBan
	if e.Ban != nil {
		b, _, err := s.store.AddBan(ctx, store.Ban{CIDR: e.Ban.CIDR, Reason: e.Ban.Reason, Origin: "manual", ExpiresAt: e.Ban.ExpiresAt})
		if err != nil {
			return fmt.Errorf("record ban: %w", lookup(err))
		}
		// Kept in the operation's state, for the results to find.
		id, e.Ban.ID = b.ID, b.ID
	}
	if id == "" {
		return nil
	}
	h, err := s.holders(ctx, id)
	if err != nil {
		return err
	}
	h.Removing = e.Ban == nil
	if e.Ban != nil {
		for _, stage := range st.Stages {
			for _, v := range stage {
				h.Servers[v.ServerID] = h.Servers[v.ServerID]
			}
		}
	}
	return s.saveHolders(ctx, id, h)
}

// banKept records that one server did its part. A lifted ban stays listed
// until no server has it.
func (s *Service) banKept(ctx context.Context, e effect, serverID string) error {
	id := e.LiftBan
	if e.Ban != nil {
		id = e.Ban.ID
	}
	if id == "" {
		return nil
	}
	h, err := s.holders(ctx, id)
	if err != nil {
		return err
	}
	if e.Ban != nil {
		h.Servers[serverID] = true
		return s.saveHolders(ctx, id, h)
	}
	delete(h.Servers, serverID)
	servers, err := s.store.Servers(ctx)
	if err != nil {
		return err
	}
	left := slices.ContainsFunc(servers, func(v store.Server) bool {
		_, ok := h.Servers[v.ID]
		return ok && v.Status != store.ServerPending
	})
	if !left {
		if _, err := s.store.RemoveBan(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("remove ban: %w", err)
		}
	}
	return s.saveHolders(ctx, id, h)
}

// showHolders adds to an approved ban which servers have it.
func (s *Service) showHolders(ctx context.Context, b *Ban, servers []store.Server) error {
	h, err := s.holders(ctx, b.ID)
	if err != nil {
		return err
	}
	b.Approved, b.Removing = true, h.Removing
	for _, v := range servers {
		if v.Status == store.ServerPending {
			continue
		}
		confirmed, sent := h.Servers[v.ID]
		switch {
		case h.Removing && sent, !h.Removing && confirmed:
			b.HeldByServerIDs = append(b.HeldByServerIDs, v.ID)
		case !h.Removing:
			b.MissingServerIDs = append(b.MissingServerIDs, v.ID)
		}
	}
	return nil
}

// The widest ranges the signer lets a person ban.
const (
	widestBanBits4 = 8
	widestBanBits6 = 32
)

// banAddRange blocks a range that agents take only under a person's key. Only
// such ranges are made here, so a ban's width says how it has to be lifted.
func (b *builder) banAddRange(params json.RawMessage) error {
	var p struct {
		CIDR     string `json:"cidr"`
		Reason   string `json:"reason"`
		Duration int64  `json:"duration_seconds"`
		ID       string `json:"id"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	servers := b.enrolled()
	if p.ID != "" {
		// Again for the servers that missed it, to the same end.
		old, err := b.s.store.BanByID(b.ctx, p.ID)
		if err != nil {
			return lookup(err)
		}
		h, err := b.s.holders(b.ctx, old.ID)
		if err != nil {
			return err
		}
		if !needsApprovalToLift(old) || h.Removing {
			return conflict("This ban is already being lifted or needs no approval")
		}
		servers = slices.DeleteFunc(servers, func(v store.Server) bool { return h.Servers[v.ID] })
		if len(servers) == 0 {
			return invalid("Every server already has this ban")
		}
		p.CIDR, p.Reason = old.CIDR, old.Reason
		p.Duration = int64(max(old.ExpiresAt.Sub(b.s.now()), time.Second) / time.Second)
	}
	r, err := gateway.ParsePrefix(p.CIDR)
	if err != nil || r.Addr().Is4In6() || r.Addr().Is4() && r.Bits() < widestBanBits4 || r.Addr().Is6() && r.Bits() < widestBanBits6 {
		return invalid("Range is not valid: the widest allowed is /8 (IPv4) or /32 (IPv6)")
	}
	if !gateway.NeedsApproval(r) {
		return invalid("This range can be banned at once, no approval needed")
	}
	if p.Duration <= 0 || p.Duration > int64(gateway.MaxBanDuration/time.Second) {
		return invalid("Ban duration is not valid")
	}
	protected, err := b.s.gw.Protected(b.ctx)
	if err != nil {
		return err
	}
	if gateway.Overlaps(r, protected) {
		return forbidden("This address is protected and cannot be banned")
	}
	// The signer refuses an end more than seven days ahead by its own clock,
	// which may be a little behind this one.
	d := min(time.Duration(p.Duration)*time.Second, gateway.MaxBanDuration-command.MaxClockSkew)
	ban := banEffect{CIDR: r.String(), Reason: clean(p.Reason, 200), ExpiresAt: b.s.now().Add(d).UTC().Truncate(time.Second)}
	text := "Ban " + ban.CIDR + " (" + signer.RangeSize(r) + ") for " + span(d)
	if err := b.banOn(servers, text, func() *wardenv1.SyncBans {
		return &wardenv1.SyncBans{Add: []*wardenv1.Ban{{Cidr: ban.CIDR, Reason: ban.Reason, Origin: "manual",
			ExpiresAt: timestamppb.New(ban.ExpiresAt)}}}
	}); err != nil {
		return err
	}
	b.warn("danger", "", "Every address in "+ban.CIDR+" is banned on servers in enforce mode")
	b.plan.Effect.Ban = &ban
	b.plan.Summary = text + " on " + b.serverNames(servers)
	return nil
}

// span writes a duration for a person. An hour of the day would need the
// reader's time zone, which the hub does not know.
func span(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return quantity(int(d.Round(24*time.Hour)/(24*time.Hour)), "day")
	case d >= 2*time.Hour:
		return quantity(int(d.Round(time.Hour)/time.Hour), "hour")
	}
	return quantity(max(1, int(d.Round(time.Minute)/time.Minute)), "minute")
}

// quantity writes a count with its unit in the singular or plural.
func quantity[N int | uint64](n N, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// banRemoveRange lifts a ban that a person approved: agents keep those until
// a person's key says otherwise.
func (b *builder) banRemoveRange(params json.RawMessage) error {
	var p struct {
		ID string `json:"id"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	ban, err := b.s.store.BanByID(b.ctx, p.ID)
	if err != nil {
		return lookup(err)
	}
	if !needsApprovalToLift(ban) {
		return invalid("This ban can be lifted at once, no approval needed")
	}
	h, err := b.s.holders(b.ctx, ban.ID)
	if err != nil {
		return err
	}
	servers := slices.DeleteFunc(b.enrolled(), func(v store.Server) bool {
		_, ok := h.Servers[v.ID]
		return !ok
	})
	if len(servers) == 0 {
		servers = b.enrolled()
	}
	if err := b.banOn(servers, "Lift ban on "+ban.CIDR, func() *wardenv1.SyncBans {
		return &wardenv1.SyncBans{RemoveCidrs: []string{ban.CIDR}}
	}); err != nil {
		return err
	}
	b.plan.Effect.LiftBan = ban.ID
	b.plan.Summary = "Lift ban on " + ban.CIDR + " on " + b.serverNames(servers)
	return nil
}

func (b *builder) serverNames(list []store.Server) string {
	var ids []string
	for _, v := range list {
		ids = append(ids, v.ID)
	}
	return b.names(ids)
}

// banOn puts one change of bans on each of the servers.
func (b *builder) banOn(servers []store.Server, text string, body func() *wardenv1.SyncBans) error {
	if len(servers) == 0 {
		return invalid("No servers yet")
	}
	for _, v := range servers {
		if err := b.single(v.ID, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_SyncBans{SyncBans: body()}
		}); err != nil {
			return err
		}
		b.note(v.ID, []string{text}, nil)
	}
	return nil
}

func needsApprovalToLift(b store.Ban) bool {
	p, err := netip.ParsePrefix(b.CIDR)
	return err == nil && gateway.NeedsApproval(p)
}

// approvalNeeded refuses what only an approval action may do.
func approvalNeeded(message string) error {
	return &Error{Code: CodeConflict, Reason: policy.ReasonBanNeedsApproval, Message: message}
}
