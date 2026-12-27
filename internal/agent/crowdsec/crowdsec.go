// Package crowdsec reads ban decisions from the CrowdSec Local API on the same
// host and turns them into bans to add and CIDRs to remove.
//
// It does not know the allowlist; the caller checks every ban against it.
package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
)

const (
	// DefaultURL is where the Local API listens.
	DefaultURL = "http://127.0.0.1:8080"
	// MaxBanDuration is the longest a ban lasts before it must be renewed.
	MaxBanDuration = 7 * 24 * time.Hour

	// OriginLocal, OriginManual and OriginCommunity are the values of
	// Ban.origin.
	OriginLocal     = "crowdsec"
	OriginManual    = "manual"
	OriginCommunity = "community"

	interval         = 10 * time.Second
	maxBackoff       = 5 * time.Minute
	maxResponseBytes = 64 << 20
	maxActive        = 200_000
	maxReasonBytes   = 200
)

// Options configure a Client.
type Options struct {
	URL     string // DefaultURL when empty; must be a loopback address
	KeyFile string // holds the bouncer API key; read on every request
	Now     func() time.Time
	// Wait pauses between polls; it returns early with ctx's error.
	Wait func(ctx context.Context, d time.Duration) error
	Log  *slog.Logger
}

// Update is what changed since the previous one.
type Update struct {
	// Full means Add and Community are everything in force: bans from an
	// earlier update that are not in them have ended. Remove is empty then.
	Full      bool
	Add       []*wardenv1.Ban // decided on this host
	Community []*wardenv1.Ban // from the community blocklist and other lists
	Remove    []string        // CIDRs no decision covers any more
}

type decision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

// Client follows the decision stream. It is not safe for concurrent use.
type Client struct {
	opt  Options
	url  string
	http *http.Client
	// active remembers which decisions cover each CIDR and until when, so
	// that one of several expiring does not lift the ban.
	active map[netip.Prefix]map[int64]time.Time
	synced bool
}

// New checks the options and returns a client.
func New(opt Options) (*Client, error) {
	if opt.URL == "" {
		opt.URL = DefaultURL
	}
	u, err := url.Parse(opt.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, errors.New("invalid local api url")
	}
	// The key must not leave the host.
	if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("local api url is not a loopback address")
	}
	if opt.KeyFile == "" {
		return nil, errors.New("no api key file")
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Wait == nil {
		opt.Wait = wait
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	return &Client{
		opt: opt,
		url: strings.TrimSuffix(opt.URL, "/") + "/v1/decisions/stream",
		http: &http.Client{
			Timeout:       60 * time.Second,
			Transport:     &http.Transport{Proxy: nil, MaxIdleConns: 1, IdleConnTimeout: time.Minute},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		active: map[netip.Prefix]map[int64]time.Time{},
	}, nil
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run polls until ctx ends and returns its error. apply receives every
// non-empty update and every full one. After a failed poll or apply the next
// update is a full one, since the server does not repeat what it has sent.
func (c *Client) Run(ctx context.Context, apply func(context.Context, Update) error) error {
	delay := interval
	for {
		u, err := c.Poll(ctx)
		if err == nil && (u.Full || len(u.Add)+len(u.Community)+len(u.Remove) > 0) {
			if err = apply(ctx, u); err != nil {
				c.synced = false
				err = fmt.Errorf("apply decisions: %w", err)
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			c.opt.Log.Warn("read crowdsec decisions", "error", err)
			delay = min(delay*2, maxBackoff)
		} else {
			delay = interval
		}
		// Jitter keeps retries from falling into step with anything.
		if err := c.opt.Wait(ctx, delay*9/10+rand.N(delay/5)); err != nil {
			return err
		}
	}
}

// Poll asks once: for everything the first time and after a failure, for the
// changes otherwise.
func (c *Client) Poll(ctx context.Context) (Update, error) {
	full := !c.synced
	// Cleared until the answer has been read in whole.
	c.synced = false
	body, err := c.get(ctx, full)
	if err != nil {
		return Update{}, err
	}
	if full {
		clear(c.active)
	}
	now := c.opt.Now()
	u := Update{Full: full}
	removed := map[netip.Prefix]bool{}
	for _, d := range body.Deleted {
		p, ok := target(d)
		if !ok {
			continue
		}
		ids, known := c.active[p]
		delete(ids, d.ID)
		for id, until := range ids {
			if !until.After(now) {
				delete(ids, id)
			}
		}
		if len(ids) == 0 {
			// A ban from before a restart is not in the map and is
			// still to be removed.
			if known {
				delete(c.active, p)
			}
			removed[p] = true
		}
	}
	skipped := 0
	// One ban per CIDR: the longest, and a decision of this host's own
	// over one from a list.
	added := map[netip.Prefix]*wardenv1.Ban{}
	var order []netip.Prefix
	for _, d := range body.New {
		p, ok := target(d)
		lasts, err := time.ParseDuration(d.Duration)
		if !ok || err != nil || lasts <= 0 {
			continue
		}
		if c.active[p] == nil {
			if len(c.active) >= maxActive {
				skipped++
				continue
			}
			c.active[p] = map[int64]time.Time{}
		}
		until := now.Add(min(lasts, MaxBanDuration))
		c.active[p][d.ID] = until
		delete(removed, p)
		ban := added[p]
		if ban == nil {
			ban = &wardenv1.Ban{Cidr: p.String()}
			added[p] = ban
			order = append(order, p)
		}
		origin := originOf(d.Origin)
		if ban.Origin == "" || ban.Origin == OriginCommunity && origin != OriginCommunity {
			ban.Origin, ban.Reason = origin, clean(d.Scenario)
		}
		if ban.ExpiresAt == nil || until.After(ban.ExpiresAt.AsTime()) {
			ban.ExpiresAt = timestamppb.New(until)
		}
	}
	for _, p := range order {
		// A decision still in force may outlast the ones just received.
		ban := added[p]
		for _, until := range c.active[p] {
			if until.After(ban.ExpiresAt.AsTime()) {
				ban.ExpiresAt = timestamppb.New(until)
			}
		}
		if ban.Origin == OriginCommunity {
			u.Community = append(u.Community, ban)
		} else {
			u.Add = append(u.Add, ban)
		}
	}
	if skipped > 0 {
		c.opt.Log.Warn("too many crowdsec decisions", "skipped", skipped)
	}
	if !full {
		for p := range removed {
			u.Remove = append(u.Remove, p.String())
		}
		slices.Sort(u.Remove)
	}
	c.synced = true
	return u, nil
}

func originOf(crowdsec string) string {
	switch strings.ToLower(crowdsec) {
	case "capi", "lists":
		return OriginCommunity
	case "cscli", "cscli-import":
		return OriginManual
	}
	return OriginLocal
}

type stream struct {
	New     []decision `json:"new"`
	Deleted []decision `json:"deleted"`
}

func (c *Client) get(ctx context.Context, startup bool) (stream, error) {
	var body stream
	key, err := readKey(c.opt.KeyFile)
	if err != nil {
		return body, err
	}
	u := c.url
	if startup {
		u += "?startup=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return body, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("X-Api-Key", key)
	// The Local API wants "name/version" and logs a warning for anything else.
	req.Header.Set("User-Agent", "warden-agent/1")
	res, err := c.http.Do(req)
	if err != nil {
		return body, fmt.Errorf("ask local api: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return body, fmt.Errorf("local api answered %d", res.StatusCode)
	}
	limited := &io.LimitedReader{R: res.Body, N: maxResponseBytes + 1}
	if err := json.NewDecoder(limited).Decode(&body); err != nil {
		if limited.N <= 0 {
			return body, errors.New("local api response too large")
		}
		return body, fmt.Errorf("decode decisions: %w", err)
	}
	return body, nil
}

func readKey(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read api key: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", fmt.Errorf("read api key: %w", err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" || strings.ContainsFunc(key, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return "", errors.New("api key file does not hold a key")
	}
	return key, nil
}

// target returns the addresses a ban decision covers. Other remediations,
// other scopes and ranges too wide to be meant are refused.
func target(d decision) (netip.Prefix, bool) {
	if !strings.EqualFold(d.Type, "ban") {
		return netip.Prefix{}, false
	}
	var p netip.Prefix
	switch {
	case strings.EqualFold(d.Scope, "ip"):
		a, err := netip.ParseAddr(d.Value)
		if err != nil || a.Zone() != "" {
			return p, false
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	case strings.EqualFold(d.Scope, "range"):
		q, err := netip.ParsePrefix(d.Value)
		if err != nil || q.Addr().Is4In6() {
			return p, false
		}
		p = q.Masked()
	default:
		return p, false
	}
	a := p.Addr()
	if a.IsUnspecified() || a.IsLoopback() || a.Is4() && p.Bits() < 8 || a.Is6() && p.Bits() < 19 {
		return netip.Prefix{}, false
	}
	return p, true
}

// clean bounds a scenario name and removes control characters.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxReasonBytes {
		s = s[:maxReasonBytes]
	}
	return strings.ToValidUTF8(s, "")
}
