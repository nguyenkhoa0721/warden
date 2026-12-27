package plan

import (
	"net/netip"
	"slices"
	"time"
)

// Ban is a source that is dropped until Expires.
type Ban struct {
	Prefix  netip.Prefix
	Expires time.Time
}

// MinBanTimeout is the shortest lifetime worth loading into the kernel.
const MinBanTimeout = time.Second

// BanSets splits live bans into the four ban sets. Single addresses go to hash
// sets, which update in constant time. Wider prefixes go to interval sets,
// which refuse overlaps, so overlapping ranges are cut into disjoint pieces that
// each last as long as the longest ban covering them.
func BanSets(bans []Ban, now time.Time) []Set {
	sets := []Set{
		{Name: SetBan4, Kind: SetHosts, Family: FamilyV4},
		{Name: SetBan6, Kind: SetHosts, Family: FamilyV6},
		{Name: SetBanNet4, Kind: SetRanges, Family: FamilyV4},
		{Name: SetBanNet6, Kind: SetRanges, Family: FamilyV6},
	}
	var nets4, nets6 []Ban
	for _, b := range bans {
		ttl := b.Expires.Sub(now)
		if ttl < MinBanTimeout {
			continue
		}
		a := b.Prefix.Addr()
		switch {
		case b.Prefix.IsSingleIP():
			i := 1
			if a.Is4() {
				i = 0
			}
			sets[i].Elements = append(sets[i].Elements, Element{From: a, To: a, Timeout: ttl})
		case a.Is4():
			nets4 = append(nets4, b)
		default:
			nets6 = append(nets6, b)
		}
	}
	sets[2].Elements = flatten(nets4, now)
	sets[3].Elements = flatten(nets6, now)
	return sets
}

// flatten relies on CIDR prefixes being either nested or disjoint: walking them
// in address order with a stack of the enclosing bans yields disjoint pieces.
func flatten(bans []Ban, now time.Time) []Element {
	slices.SortFunc(bans, func(a, b Ban) int { return comparePrefix(a.Prefix, b.Prefix) })
	type open struct {
		end netip.Addr
		exp time.Time
	}
	var out []Element
	var stack []open
	var cursor netip.Addr // first address not yet emitted inside the stack
	emit := func(from, to netip.Addr, exp time.Time) {
		ttl := exp.Sub(now)
		if n := len(out); n > 0 && out[n-1].To.Next() == from && out[n-1].Timeout == ttl {
			out[n-1].To = to
			return
		}
		out = append(out, Element{From: from, To: to, Timeout: ttl})
	}
	closeUntil := func(start netip.Addr) {
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			if start.IsValid() && !top.end.Less(start) {
				return
			}
			if cursor.IsValid() && !top.end.Less(cursor) {
				emit(cursor, top.end, top.exp)
				cursor = top.end.Next()
			}
			stack = stack[:len(stack)-1]
		}
	}
	for _, b := range bans {
		start, end, exp := b.Prefix.Addr(), LastAddr(b.Prefix), b.Expires
		closeUntil(start)
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if cursor.Less(start) {
				emit(cursor, start.Prev(), top.exp)
			}
			if top.exp.After(exp) {
				exp = top.exp
			}
		}
		stack = append(stack, open{end, exp})
		cursor = start
	}
	closeUntil(netip.Addr{})
	return out
}
