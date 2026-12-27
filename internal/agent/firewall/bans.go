package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

// Limits on bans.
const (
	MaxBans         = 65536
	MaxAllowlist    = 1024
	MaxBanDuration  = 7 * 24 * time.Hour
	minBanBits4     = 8
	minBanBits6     = 32
	maxBanTextBytes = 256
	maxRejected     = 100
)

// Limits on bans made with the automatic key, which a compromised hub holds.
// Without them it could cut a server off from most of the internet.
const (
	MinAutomaticBits4 = 24
	MinAutomaticBits6 = 48
	// MaxAutomaticAddrs4 and MaxAutomaticBlocks6 bound what all live automatic
	// bans cover together: IPv4 addresses, and distinct IPv6 /48 blocks.
	MaxAutomaticAddrs4  = 1 << 20
	MaxAutomaticBlocks6 = 4096
	overBudgetEvery     = time.Hour
)

// BanSource says on whose authority a change to the ban list is made. It comes
// from how the command was verified, never from what the command says. A higher
// source's bans are safe from a lower one's replace_all, and approved ones from
// its remove_cidrs too.
type BanSource uint8

// The sources, in rising order of authority.
const (
	// BanAutomatic is a hub command signed with the automatic key. It is the
	// only source the width and coverage limits apply to.
	BanAutomatic BanSource = iota
	// BanLocal is a decision taken on this server, by CrowdSec.
	BanLocal
	// BanApproved is a command signed with a key of the approved class.
	BanApproved
)

// RejectedBan is a ban that was not accepted.
type RejectedBan struct{ CIDR, Reason string }

// BanResult summarizes a change of the ban list.
type BanResult struct {
	Added, Removed, Total int
	// Rejected holds the first refusals; RejectedCount is all of them.
	Rejected      []RejectedBan
	RejectedCount int
	// Enforced is false when the bans are kept but drop nothing: no ruleset has
	// been applied yet, or the machine only observes. Show this to the person.
	Enforced bool
	// OverBudget counts new automatic bans refused because the live ones already
	// cover as much as they may. ReportOverBudget is true at most once an hour:
	// emit an event when it is.
	OverBudget       int
	ReportOverBudget bool
	// KeptApproved counts the CIDRs asked to be removed that stayed because an
	// approved command banned them and this change is not one.
	KeptApproved int
}

func (r *BanResult) reject(cidr, reason string) {
	r.RejectedCount++
	if len(r.Rejected) < maxRejected {
		r.Rejected = append(r.Rejected, RejectedBan{clip(cidr), reason})
	}
}

func clip(s string) string {
	if len(s) > maxBanTextBytes {
		return s[:maxBanTextBytes]
	}
	return s
}

type banEntry struct {
	*wardenv1.Ban
	source BanSource
}

type banList map[netip.Prefix]banEntry

// The stored file keeps each ban's source in front of its origin, so that both
// are written at once. Every stored entry is tagged, so no origin can forge one.
var sourceTags = [...]string{BanAutomatic: "automatic:", BanLocal: "local:", BanApproved: "approved:"}

func tooWide(p netip.Prefix, src BanSource) bool {
	min4, min6 := minBanBits4, minBanBits6
	if src == BanAutomatic {
		min4, min6 = MinAutomaticBits4, MinAutomaticBits6
	}
	return p.Addr().Is4() && p.Bits() < min4 || p.Addr().Is6() && p.Bits() < min6
}

// coverage is what the automatic bans of a list cover together. Nested ranges
// count more than once, which only errs on the safe side.
type coverage struct {
	addrs4  int
	blocks6 map[netip.Prefix]bool
}

// add counts p and reports whether it fits; if not, nothing is counted.
func (c *coverage) add(p netip.Prefix) bool {
	if p.Addr().Is4() {
		n := 1 << (32 - p.Bits())
		if c.addrs4+n > MaxAutomaticAddrs4 {
			return false
		}
		c.addrs4 += n
		return true
	}
	// Automatic bans are never wider than a block, so each lies in one.
	block := netip.PrefixFrom(p.Addr(), MinAutomaticBits6).Masked()
	if !c.blocks6[block] {
		if len(c.blocks6) >= MaxAutomaticBlocks6 {
			return false
		}
		c.blocks6[block] = true
	}
	return true
}

// parseBanCIDR accepts a CIDR or a single address.
func parseBanCIDR(s string) (netip.Prefix, error) {
	if len(s) <= 64 {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			a = a.Unmap()
			return netip.PrefixFrom(a, a.BitLen()), nil
		}
	}
	return plan.ParsePrefix(s)
}

// Bans of these would break the machine itself.
var neverBanned = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

func (m *Manager) loadBans() (banList, error) {
	msg := &wardenv1.SyncBans{}
	out := banList{}
	if _, err := m.store.load(fileBans, msg); err != nil {
		return out, err
	}
	for _, b := range msg.Add {
		p, err := parseBanCIDR(b.GetCidr())
		src := BanAutomatic
		for s, tag := range sourceTags {
			if rest, ok := strings.CutPrefix(b.GetOrigin(), tag); ok {
				src, b.Origin = BanSource(s), rest
				break
			}
		}
		if err == nil && !tooWide(p, src) && b.GetExpiresAt().AsTime().After(m.now()) && len(out) < MaxBans {
			out[p] = banEntry{b, src}
		}
	}
	return out, nil
}

func (l banList) sorted() []*wardenv1.Ban {
	out := make([]*wardenv1.Ban, 0, len(l))
	for _, b := range l {
		out = append(out, b.Ban)
	}
	slices.SortFunc(out, func(a, b *wardenv1.Ban) int { return cmpString(a.Cidr, b.Cidr) })
	return out
}

func (m *Manager) saveBans(l banList) error {
	msg := &wardenv1.SyncBans{Add: make([]*wardenv1.Ban, 0, len(l))}
	for _, e := range l {
		msg.Add = append(msg.Add, &wardenv1.Ban{Cidr: e.Cidr, ExpiresAt: e.ExpiresAt, Reason: e.Reason, Origin: sourceTags[e.source] + e.Origin})
	}
	slices.SortFunc(msg.Add, func(a, b *wardenv1.Ban) int { return cmpString(a.Cidr, b.Cidr) })
	return m.store.save(fileBans, msg)
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// planBans drops whatever touches exempt addresses, which may have been added
// after the ban.
func (l banList) planBans(exempt []netip.Prefix) []plan.Ban {
	out := make([]plan.Ban, 0, len(l))
	for p, b := range l {
		if !plan.Overlaps(p, exempt) {
			out = append(out, plan.Ban{Prefix: p, Expires: b.ExpiresAt.AsTime()})
		}
	}
	return out
}

func (l banList) sets(exempt []netip.Prefix, now time.Time) []plan.Set {
	return plan.BanSets(l.planBans(exempt), now)
}

// exempt lists every address that must never be banned. spec may be nil.
func (m *Manager) exempt(spec *plan.Spec) []netip.Prefix {
	out := slices.Clone(neverBanned)
	if spec != nil {
		out = append(out, spec.Protected.Unbannable()...)
	}
	stored := &wardenv1.ProtectedAccess{}
	if found, err := m.store.load(fileProtected, stored); found && err == nil {
		if p, err := plan.ParseProtected(stored, false); err == nil {
			out = append(out, p.Unbannable()...)
		}
	}
	allow := &wardenv1.SyncAllowlist{}
	if found, err := m.store.load(fileAllowlist, allow); found && err == nil {
		if p, err := plan.ParsePrefixes(allow.Cidrs, MaxAllowlist); err == nil {
			out = append(out, p...)
		}
	}
	if m.opts.LocalAccess != nil {
		for _, a := range m.opts.LocalAccess().HubAddrs {
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// dropExemptBans forgets the bans a new policy no longer allows. Loading the
// ruleset already left them out of the kernel.
func (m *Manager) dropExemptBans() error {
	old, err := m.loadBans()
	if err != nil {
		return err
	}
	exempt := m.exempt(m.inForce())
	next := banList{}
	for p, b := range old {
		if !plan.Overlaps(p, exempt) {
			next[p] = b
		}
	}
	if len(next) == len(old) {
		return nil
	}
	return m.saveBans(next)
}

// SyncBans is SyncBansFrom with the least authority, BanAutomatic.
func (m *Manager) SyncBans(ctx context.Context, cmd *wardenv1.SyncBans) (BanResult, error) {
	return m.SyncBansFrom(ctx, BanAutomatic, cmd)
}

// SyncBansFrom changes the ban list and, in enforce mode, drops what newly
// banned sources send, on open connections too. Connections this machine opened
// to them keep working. A refused entry does not fail the others.
//
// replace_all removes the bans of src and of lower sources only. remove_cidrs
// lifts any ban but an approved one, which takes BanApproved, so that a person
// can undo a wrong CrowdSec ban quickly. A ban held by a higher source can be
// lengthened by a lower one but not shortened.
func (m *Manager) SyncBansFrom(ctx context.Context, src BanSource, cmd *wardenv1.SyncBans) (BanResult, error) {
	var res BanResult
	if src > BanApproved {
		return res, fmt.Errorf("%w: unknown ban source %d", ErrInvalid, src)
	}
	if len(cmd.GetAdd()) > MaxBans || len(cmd.GetRemoveCidrs()) > MaxBans {
		return res, fmt.Errorf("%w: more than %d bans in one change", ErrInvalid, MaxBans)
	}
	unlock, err := m.lock(ctx)
	if err != nil {
		return res, err
	}
	defer unlock()

	spec := m.inForce()
	exempt := m.exempt(spec)
	old, err := m.loadBans()
	if err != nil {
		if !cmd.GetReplaceAll() {
			return res, err
		}
		old = banList{}
	}
	next := banList{}
	for p, b := range old {
		if (!cmd.GetReplaceAll() || b.source > src) && !plan.Overlaps(p, exempt) {
			next[p] = b
		}
	}
	for _, s := range cmd.GetRemoveCidrs() {
		p, err := parseBanCIDR(s)
		if err != nil {
			res.reject(s, "bad CIDR")
			continue
		}
		// A replace_all has already kept it: next holds what outranks src.
		if src != BanApproved && next[p].source == BanApproved {
			res.KeptApproved++
			continue
		}
		delete(next, p)
	}
	used := coverage{blocks6: map[netip.Prefix]bool{}}
	for p, b := range next {
		if b.source == BanAutomatic {
			used.add(p)
		}
	}
	// Bans already in force are taken first, so that a full budget refuses the
	// new ones and keeps the old, whatever order a resync lists them in.
	add := slices.Clone(cmd.GetAdd())
	held := func(b *wardenv1.Ban) int {
		p, err := parseBanCIDR(b.GetCidr())
		if _, ok := old[p]; err == nil && ok {
			return 0
		}
		return 1
	}
	if cmd.GetReplaceAll() {
		slices.SortStableFunc(add, func(a, b *wardenv1.Ban) int { return held(a) - held(b) })
	}
	now := m.now()
	latest := now.Add(MaxBanDuration)
	for _, b := range add {
		p, err := parseBanCIDR(b.GetCidr())
		if err != nil {
			res.reject(b.GetCidr(), "bad CIDR")
			continue
		}
		prev, have := next[p]
		if !have {
			// Dropped by replace_all, and listed again.
			prev, have = old[p]
		}
		switch {
		// What a higher source already holds may be listed again at any width.
		case tooWide(p, src) && !(have && prev.source > src):
			res.reject(b.GetCidr(), widthReason(p, src))
			continue
		case plan.Overlaps(p, exempt):
			res.reject(b.GetCidr(), "protected or allowlisted address")
			continue
		case b.GetExpiresAt() == nil || b.ExpiresAt.AsTime().Sub(now) < plan.MinBanTimeout:
			res.reject(b.GetCidr(), "already expired")
			continue
		}
		expires := b.ExpiresAt.AsTime()
		if expires.After(latest) {
			expires = latest
		}
		source := src
		if have && prev.source > src {
			if tooWide(p, src) || !expires.After(prev.ExpiresAt.AsTime()) {
				next[p] = prev
				continue
			}
			source = prev.source
		}
		if _, ok := next[p]; !ok {
			if len(next) >= MaxBans {
				res.reject(b.GetCidr(), "ban list is full")
				continue
			}
			if source == BanAutomatic && !used.add(p) {
				res.OverBudget++
				res.reject(b.GetCidr(), "automatic bans already cover as much as they may")
				continue
			}
		}
		next[p] = banEntry{&wardenv1.Ban{Cidr: p.String(), ExpiresAt: timestamppb.New(expires), Reason: clip(b.Reason), Origin: clip(b.Origin)}, source}
	}
	if res.OverBudget > 0 && now.Sub(m.overBudgetAt) >= overBudgetEvery {
		m.overBudgetAt, res.ReportOverBudget = now, true
		m.log.Warn("automatic ban limit reached", "refused", res.OverBudget)
	}
	return m.commitBans(ctx, spec, old, next, res)
}

func widthReason(p netip.Prefix, src BanSource) string {
	if src != BanAutomatic {
		return "range too wide"
	}
	bits := MinAutomaticBits6
	if p.Addr().Is4() {
		bits = MinAutomaticBits4
	}
	return fmt.Sprintf("range too wide: wider than /%d needs an approved command", bits)
}

// SyncAllowlist replaces the addresses that are never banned and lifts the bans
// that touch them.
func (m *Manager) SyncAllowlist(ctx context.Context, cmd *wardenv1.SyncAllowlist) error {
	if _, err := plan.ParsePrefixes(cmd.GetCidrs(), MaxAllowlist); err != nil {
		return err
	}
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := m.store.save(fileAllowlist, cmd); err != nil {
		return err
	}
	old, err := m.loadBans()
	if err != nil {
		return err
	}
	spec := m.inForce()
	exempt := m.exempt(spec)
	next := banList{}
	for p, b := range old {
		if !plan.Overlaps(p, exempt) {
			next[p] = b
		}
	}
	_, err = m.commitBans(ctx, spec, old, next, BanResult{})
	return err
}

// commitBans saves the list, then brings the kernel up to date with the difference.
func (m *Manager) commitBans(ctx context.Context, spec *plan.Spec, old, next banList, res BanResult) (BanResult, error) {
	added := 0
	var addHosts []plan.Element
	var removeHosts []netip.Addr
	netsChanged := false
	now := m.now()
	for p, b := range next {
		prev, ok := old[p]
		if ok && prev.ExpiresAt.AsTime().Equal(b.ExpiresAt.AsTime()) {
			continue
		}
		if !ok {
			added++
		}
		if p.IsSingleIP() {
			addHosts = append(addHosts, plan.Element{From: p.Addr(), To: p.Addr(), Timeout: b.ExpiresAt.AsTime().Sub(now)})
		} else {
			netsChanged = true
		}
	}
	for p := range old {
		if _, ok := next[p]; ok {
			continue
		}
		res.Removed++
		if p.IsSingleIP() {
			removeHosts = append(removeHosts, p.Addr())
		} else {
			netsChanged = true
		}
	}
	res.Added, res.Total = added, len(next)

	if err := m.saveBans(next); err != nil {
		return res, err
	}
	if spec == nil {
		return res, nil
	}
	res.Enforced = spec.Enforce
	var err error
	if netsChanged {
		sets := next.sets(m.exempt(spec), now)
		err = m.k.replaceSets(sets[2:]) // the two range sets
	}
	if err == nil && (len(addHosts) > 0 || len(removeHosts) > 0) {
		err = m.k.updateHosts(addHosts, removeHosts)
	}
	if err != nil {
		m.log.Warn("incremental ban update failed, reloading", "error", err)
		if err := m.load(spec); err != nil {
			return res, fmt.Errorf("load bans: %w", err)
		}
	}
	return res, nil
}

// Bans returns the live ban list.
func (m *Manager) Bans(ctx context.Context) ([]*wardenv1.Ban, error) {
	unlock, err := m.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	l, err := m.loadBans()
	if err != nil {
		return nil, err
	}
	return l.sorted(), nil
}
