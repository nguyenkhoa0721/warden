package runtime

import (
	"cmp"
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/crowdsec"
	"warden/internal/agent/firewall"
	"warden/internal/core"
)

const (
	maxTrackedBans = firewall.MaxBans
	banReportChunk = 1000
)

// Sources that are never banned on the word of CrowdSec or an automatic
// command. The firewall refuses loopback and the allowlist itself.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

func banPrefix(s string) (netip.Prefix, bool) {
	if len(s) > 64 {
		return netip.Prefix{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func private(p netip.Prefix) bool {
	return slices.ContainsFunc(privateRanges, p.Overlaps)
}

type localBan struct {
	ban *wardenv1.Ban
	seq uint64
}

// banBook keeps apart what this server decided from what the hub sent, so
// that neither undoes the other.
type banBook struct {
	path string // of the hub's list, which a restart must not forget
	now  func() time.Time

	mu       sync.Mutex
	emit     func(*wardenv1.Event)
	fw       Firewall
	hub      map[netip.Prefix]time.Time
	crowd    map[netip.Prefix]bool // every CrowdSec ban in force
	local    map[netip.Prefix]localBan
	seq      uint64
	sawCrowd bool
}

func newBanBook(stateDir string, fw Firewall, emit func(*wardenv1.Event), now func() time.Time) *banBook {
	b := &banBook{path: filepath.Join(stateDir, "bans-hub.json"), now: now, fw: fw, emit: emit,
		hub: map[netip.Prefix]time.Time{}, crowd: map[netip.Prefix]bool{}, local: map[netip.Prefix]localBan{}}
	saved := map[netip.Prefix]time.Time{}
	if loadJSON(b.path, &saved) == nil {
		b.hub = saved
	}
	return b
}

type banSummary struct {
	Added    int                    `json:"added"`
	Removed  int                    `json:"removed"`
	Total    int                    `json:"total"`
	Enforced bool                   `json:"enforced"`
	Refused  int                    `json:"refused"`
	Rejected []firewall.RejectedBan `json:"rejected,omitempty"`
	// OverBudget counts the automatic bans refused because those in force
	// already cover as much as they may.
	OverBudget int `json:"over_budget"`
	// KeptApproved counts the bans asked to be lifted that a person had
	// approved: lifting those takes approval too.
	KeptApproved int `json:"kept_approved"`
}

// sync is the one way bans reach the firewall.
func (b *banBook) sync(ctx context.Context, src firewall.BanSource, cmd *wardenv1.SyncBans) (firewall.BanResult, error) {
	res, err := b.fw.SyncBansFrom(ctx, src, cmd)
	if res.ReportOverBudget {
		id, idErr := uuid.NewV7()
		if idErr != nil {
			id = uuid.New()
		}
		b.emit(&wardenv1.Event{
			Id: id.String(), At: timestamppb.New(b.now()), Kind: core.EventNote,
			Severity: wardenv1.Severity_SEVERITY_HIGH, Subject: "automatic ban limit reached",
			Attributes: map[string]string{"action": "ban_limit", "refused": strconv.Itoa(res.OverBudget)},
		})
	}
	return res, err
}

// fromHub applies a hub's change. approved says the key that verified the
// command is of the approved class: a person agreed, which alone bans a
// private address or lifts an approved ban. Anything else is automatic.
func (b *banBook) fromHub(ctx context.Context, cmd *wardenv1.SyncBans, approved bool) (banSummary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var sum banSummary
	src := firewall.BanAutomatic
	if approved {
		src = firewall.BanApproved
	}
	out := &wardenv1.SyncBans{ReplaceAll: cmd.GetReplaceAll(), RemoveCidrs: cmd.GetRemoveCidrs()}
	if cmd.GetReplaceAll() {
		clear(b.hub)
	}
	for _, s := range cmd.GetRemoveCidrs() {
		if p, ok := banPrefix(s); ok {
			delete(b.hub, p)
			delete(b.crowd, p)
			delete(b.local, p)
		}
	}
	incoming := map[netip.Prefix]bool{}
	for _, ban := range cmd.GetAdd() {
		p, ok := banPrefix(ban.GetCidr())
		if ok && private(p) && !approved {
			sum.Refused++
			if len(sum.Rejected) < 20 {
				sum.Rejected = append(sum.Rejected, firewall.RejectedBan{CIDR: p.String(), Reason: "private address needs approval"})
			}
			continue
		}
		out.Add = append(out.Add, ban)
		if ok && len(b.hub) < maxTrackedBans {
			b.hub[p] = ban.GetExpiresAt().AsTime()
			incoming[p] = true
		}
	}
	now := b.now()
	for p, until := range b.hub {
		if !until.After(now) {
			delete(b.hub, p)
		}
	}
	res, err := b.sync(ctx, src, out)
	if err != nil {
		return sum, err
	}
	if cmd.GetReplaceAll() {
		// What CrowdSec decided here goes back with its own authority, not
		// with the command's.
		local := &wardenv1.SyncBans{}
		for p, l := range b.local {
			if !incoming[p] && l.ban.GetExpiresAt().AsTime().After(b.now()) {
				local.Add = append(local.Add, l.ban)
			}
		}
		if len(local.Add) > 0 {
			again, err := b.sync(ctx, firewall.BanLocal, local)
			if err != nil {
				return sum, err
			}
			res.Total = again.Total
		}
	}
	if err := saveJSON(b.path, b.hub); err != nil {
		return sum, err
	}
	sum.Added, sum.Removed, sum.Total, sum.Enforced = res.Added, res.Removed, res.Total, res.Enforced
	sum.Refused += res.RejectedCount
	sum.Rejected = append(sum.Rejected, res.Rejected...)
	sum.OverBudget, sum.KeptApproved = res.OverBudget, res.KeptApproved
	return sum, nil
}

// fromCrowdSec applies what CrowdSec on this server decided.
func (b *banBook) fromCrowdSec(ctx context.Context, u crowdsec.Update) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := &wardenv1.SyncBans{}
	now := map[netip.Prefix]bool{}
	fresh := map[netip.Prefix]*wardenv1.Ban{}
	add := func(list []*wardenv1.Ban, local bool) {
		for _, ban := range list {
			p, ok := banPrefix(ban.GetCidr())
			if !ok || private(p) || len(now) >= maxTrackedBans {
				continue
			}
			now[p] = true
			out.Add = append(out.Add, ban)
			if local {
				fresh[p] = ban
			}
		}
	}
	add(u.Community, false)
	add(u.Add, true)

	gone := map[netip.Prefix]bool{}
	if u.Full {
		for p := range b.crowd {
			gone[p] = true
		}
		// The first time, what a previous run applied is only known to
		// the firewall.
		if !b.sawCrowd {
			have, err := b.fw.Bans(ctx)
			if err != nil {
				return err
			}
			for _, ban := range have {
				p, ok := banPrefix(ban.GetCidr())
				if ok && (ban.GetOrigin() == crowdsec.OriginLocal || ban.GetOrigin() == crowdsec.OriginCommunity) {
					gone[p] = true
				}
			}
		}
	}
	for _, s := range u.Remove {
		if p, ok := banPrefix(s); ok {
			gone[p] = true
		}
	}
	for p := range gone {
		if _, fromHub := b.hub[p]; !now[p] && !fromHub {
			out.RemoveCidrs = append(out.RemoveCidrs, p.String())
		}
	}
	if len(out.Add)+len(out.RemoveCidrs) > 0 {
		if _, err := b.sync(ctx, firewall.BanLocal, out); err != nil {
			return err
		}
	}
	if u.Full {
		b.sawCrowd = true
		clear(b.crowd)
		for p := range b.local {
			if !now[p] {
				delete(b.local, p)
			}
		}
	}
	for p := range gone {
		if !now[p] {
			delete(b.crowd, p)
			delete(b.local, p)
		}
	}
	for p := range now {
		b.crowd[p] = true
	}
	for p, ban := range fresh {
		old, ok := b.local[p]
		if ok && old.ban.GetExpiresAt().AsTime().Equal(ban.GetExpiresAt().AsTime()) {
			continue
		}
		b.seq++
		b.local[p] = localBan{ban: ban, seq: b.seq}
	}
	return nil
}

// since returns local bans newer than seq, oldest first, and the number to
// ask from next time. A new connection starts from zero.
func (b *banBook) since(seq uint64) ([]*wardenv1.Ban, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if seq >= b.seq {
		return nil, seq
	}
	var list []localBan
	now := b.now()
	for _, l := range b.local {
		if l.seq > seq && l.ban.GetExpiresAt().AsTime().After(now) {
			list = append(list, l)
		}
	}
	slices.SortFunc(list, func(x, y localBan) int { return cmp.Compare(x.seq, y.seq) })
	next := b.seq
	if len(list) > banReportChunk {
		list = list[:banReportChunk]
		next = list[len(list)-1].seq
	}
	var out []*wardenv1.Ban
	for _, l := range list {
		out = append(out, l.ban)
	}
	return out, next
}
