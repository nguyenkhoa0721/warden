package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Ranges are the addresses Cloudflare connects from.
type Ranges struct {
	IPv4      []netip.Prefix `json:"ipv4"`
	IPv6      []netip.Prefix `json:"ipv6"`
	ETag      string         `json:"etag"`
	FetchedAt time.Time      `json:"fetched_at"`
}

// ErrRejected means a fetched list was not believed.
var ErrRejected = errors.New("cloudflare: address list rejected")

// These ranges are let through firewalls, so a list is judged against what
// Cloudflare's has ever looked like: 15 IPv4 ranges no wider than /13 and 7
// IPv6 ranges no wider than /29.
type limits struct {
	name     string
	v4       bool
	minCount int
	minBits  int     // shortest prefix accepted
	maxSpace float64 // in addresses for IPv4, in /48 networks for IPv6
	unit     int
	maxCount int
}

var (
	limits4 = limits{name: "IPv4", v4: true, minCount: 5, minBits: 12, maxSpace: 1 << 23, unit: 32, maxCount: 100}
	limits6 = limits{name: "IPv6", minCount: 3, minBits: 24, maxSpace: 1 << 25, unit: 48, maxCount: 100}
)

func space(list []netip.Prefix, unit int) float64 {
	var total float64
	for _, p := range list {
		total += math.Pow(2, float64(max(0, unit-p.Bits())))
	}
	return total
}

func (l limits) check(next, prev []netip.Prefix) error {
	reject := func(why string) error { return fmt.Errorf("%w: %s %s", ErrRejected, l.name, why) }
	if len(next) < l.minCount || len(next) > l.maxCount {
		return reject("list has an implausible number of ranges")
	}
	for _, p := range next {
		a := p.Addr()
		if !p.IsValid() || a.Is4() != l.v4 || a.Is4In6() || p != p.Masked() || p.Bits() < l.minBits ||
			!a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return reject("list holds a range that is too wide or not public")
		}
	}
	if space(next, l.unit) > l.maxSpace {
		return reject("list covers too many addresses")
	}
	if len(prev) > 0 && (2*len(next) < len(prev) || 2*space(next, l.unit) < space(prev, l.unit)) {
		return reject("list shrank by more than half")
	}
	return nil
}

// Validate judges a list, against the last good one when prev is not nil.
func Validate(next Ranges, prev *Ranges) error {
	var p4, p6 []netip.Prefix
	if prev != nil {
		p4, p6 = prev.IPv4, prev.IPv6
	}
	if err := limits4.check(next.IPv4, p4); err != nil {
		return err
	}
	return limits6.check(next.IPv6, p6)
}

// FetchRanges downloads and parses the published list without judging it.
func (c *Client) FetchRanges(ctx context.Context) (Ranges, error) {
	var res struct {
		ETag string   `json:"etag"`
		IPv4 []string `json:"ipv4_cidrs"`
		IPv6 []string `json:"ipv6_cidrs"`
	}
	if err := c.do(ctx, http.MethodGet, "/ips", nil, &res); err != nil {
		return Ranges{}, err
	}
	out := Ranges{ETag: res.ETag[:min(len(res.ETag), 128)]}
	for _, f := range []struct {
		in  []string
		out *[]netip.Prefix
	}{{res.IPv4, &out.IPv4}, {res.IPv6, &out.IPv6}} {
		if len(f.in) > 100 {
			return Ranges{}, fmt.Errorf("%w: too many ranges", ErrRejected)
		}
		for _, s := range f.in {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return Ranges{}, fmt.Errorf("%w: unreadable range", ErrRejected)
			}
			*f.out = append(*f.out, p)
		}
	}
	return out, nil
}

// Keeper holds the last good list, in memory and in a file.
type Keeper struct {
	client *Client
	path   string
	now    func() time.Time

	refresh sync.Mutex
	mu      sync.RWMutex
	good    *Ranges
}

// NewKeeper loads the stored list, if any.
func NewKeeper(client *Client, path string, now func() time.Time) (*Keeper, error) {
	if now == nil {
		now = time.Now
	}
	k := &Keeper{client: client, path: path, now: now}
	var r Ranges
	if err := readFile(path, &r); err != nil {
		return nil, fmt.Errorf("cloudflare: read stored ranges: %w", err)
	}
	if len(r.IPv4) > 0 {
		if err := Validate(r, nil); err != nil {
			return nil, fmt.Errorf("stored ranges: %w", err)
		}
		k.good = &r
	}
	return k, nil
}

// Current returns the last good list, or false when there has been none.
func (k *Keeper) Current() (Ranges, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.good == nil {
		return Ranges{}, false
	}
	r := *k.good
	r.IPv4, r.IPv6 = slices.Clone(r.IPv4), slices.Clone(r.IPv6)
	return r, true
}

// Refresh fetches the list and keeps it if it is believable. On any error the
// previous list stays.
func (k *Keeper) Refresh(ctx context.Context) error {
	k.refresh.Lock()
	defer k.refresh.Unlock()
	next, err := k.client.FetchRanges(ctx)
	if err != nil {
		return err
	}
	var prev *Ranges
	if p, ok := k.Current(); ok {
		prev = &p
	}
	if err := Validate(next, prev); err != nil {
		return err
	}
	next.FetchedAt = k.now()
	if err := writeFile(k.path, next); err != nil {
		return fmt.Errorf("cloudflare: store ranges: %w", err)
	}
	k.mu.Lock()
	k.good = &next
	k.mu.Unlock()
	return nil
}
