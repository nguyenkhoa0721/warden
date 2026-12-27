package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"warden/internal/hub/alert"
	"warden/internal/hub/api"
	"warden/internal/hub/auth"
	"warden/internal/hub/store"
)

type fakeJournal struct {
	entries  []store.AuditEntry
	settings map[string][]byte
	alerts   []alert.Alert
}

func (f *fakeJournal) AppendAudit(_ context.Context, e store.AuditEntry) (store.AuditEntry, error) {
	f.entries = append(f.entries, e)
	return e, nil
}

func (f *fakeJournal) Setting(_ context.Context, key string) ([]byte, error) {
	v, ok := f.settings[key]
	if !ok {
		return nil, store.ErrNotFound
	}
	return v, nil
}

func (f *fakeJournal) SetSetting(_ context.Context, key string, value []byte) error {
	f.settings[key] = value
	return nil
}

func signInsFor() (*signIns, *fakeJournal, door, *time.Time) {
	now := time.Unix(1_700_000_000, 0)
	s := newSignIns(func() time.Time { return now }, slog.New(slog.DiscardHandler))
	f := &fakeJournal{settings: map[string][]byte{}}
	return s, f, door{log: f, alert: func(a alert.Alert) { f.alerts = append(f.alerts, a) }}, &now
}

func refusedFrom(addr string) api.SignInEvent {
	return api.SignInEvent{Kind: api.SignInRefused, Address: netip.MustParseAddr(addr), Reason: "passkey"}
}

func TestRefusalsAreMergedPerAddress(t *testing.T) {
	s, f, d, now := signInsFor()
	ctx := context.Background()
	for range 500 {
		s.record(ctx, d, refusedFrom("203.0.113.5"))
	}
	// The same IPv6 /64 is one address.
	s.record(ctx, d, refusedFrom("2001:db8::1"))
	s.record(ctx, d, refusedFrom("2001:db8::2"))
	if len(f.entries) != 2 || !strings.Contains(f.entries[0].Detail, "count 1") {
		t.Fatalf("entries %+v", f.entries)
	}
	*now = now.Add(refusalWindow - time.Second)
	s.flush(ctx, d)
	if len(f.entries) != 2 {
		t.Fatalf("written within the window: %+v", f.entries)
	}
	*now = now.Add(time.Second)
	s.flush(ctx, d)
	var details []string
	for _, e := range f.entries[2:] {
		details = append(details, e.Detail)
	}
	all := strings.Join(details, "\n")
	if len(details) != 2 || !strings.Contains(all, "count 499") || !strings.Contains(all, "address 2001:db8::2") {
		t.Fatalf("after the window: %q", all)
	}
	// A flushed count opens a new window.
	s.record(ctx, d, refusedFrom("203.0.113.5"))
	if len(f.entries) != 4 {
		t.Fatalf("second entry within ten minutes: %+v", f.entries[4:])
	}
	*now = now.Add(2 * refusalWindow)
	s.flush(ctx, d)
	*now = now.Add(2 * refusalWindow)
	s.flush(ctx, d)
	if len(f.entries) != 5 || len(s.refused) != 0 {
		t.Fatalf("%d entries, %d keys kept", len(f.entries), len(s.refused))
	}
}

func TestACrowdCannotFillTheLog(t *testing.T) {
	s, f, d, _ := signInsFor()
	for i := range 5000 {
		s.record(context.Background(), d, refusedFrom("10."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250)+".1"))
	}
	if len(s.refused) > maxRefusers+1 || len(f.entries) > maxRefusers+1 {
		t.Fatalf("%d keys, %d entries", len(s.refused), len(f.entries))
	}
}

func TestNewOwnerAddressesAreTold(t *testing.T) {
	s, f, d, _ := signInsFor()
	ctx := context.Background()
	in := func(kind, user string, role auth.Role, addr string) {
		s.record(ctx, d, api.SignInEvent{Kind: kind, UserID: user, Name: user, Role: role, Address: netip.MustParseAddr(addr)})
	}
	for _, c := range []struct {
		name, kind, user, addr string
		role                   auth.Role
		alerts                 int
	}{
		{"setup teaches the address", api.SignInSetup, "u1", "203.0.113.5", auth.RoleOwner, 0},
		{"known", api.SignInAccepted, "u1", "203.0.113.5", auth.RoleOwner, 0},
		{"new", api.SignInAccepted, "u1", "198.51.100.7", auth.RoleOwner, 1},
		{"seen now", api.SignInAccepted, "u1", "198.51.100.7", auth.RoleOwner, 0},
		{"per person", api.SignInAccepted, "u2", "198.51.100.7", auth.RoleOwner, 1},
		{"not an owner", api.SignInAccepted, "u3", "192.0.2.1", auth.RoleViewer, 0},
		{"recovery", api.SignInRecovery, "u1", "203.0.113.5", "", 1},
		{"recovery again", api.SignInRecovery, "u1", "203.0.113.5", "", 1},
	} {
		before := len(f.alerts)
		in(c.kind, c.user, c.role, c.addr)
		if got := len(f.alerts) - before; got != c.alerts {
			t.Errorf("%s: %d alerts, want %d", c.name, got, c.alerts)
		}
	}
	if f.alerts[len(f.alerts)-1].Severity != alert.Critical || f.alerts[0].Severity != alert.Warning {
		t.Error("severities")
	}
	if !s.known("192.0.2.1") || s.known("192.0.2.2") {
		t.Error("addresses at hand for the limiter")
	}

	// The memory is bounded in addresses and in people.
	for i := range 3 * maxKnownAddrs {
		in(api.SignInAccepted, "u1", auth.RoleOwner, "10.0."+strconv.Itoa(i)+".1")
	}
	for i := range 3 * maxKnownPeople {
		in(api.SignInAccepted, "p"+strconv.Itoa(i), auth.RoleOwner, "10.1.0.1")
	}
	raw := string(f.settings[knownKey])
	if n := strings.Count(raw, `"user"`); n != maxKnownPeople {
		t.Errorf("%d people remembered", n)
	}
	if len(raw) > maxKnownPeople*maxKnownAddrs*64 {
		t.Errorf("%d bytes remembered", len(raw))
	}
	before := len(f.alerts)
	in(api.SignInAccepted, "u1", auth.RoleOwner, "203.0.113.5")
	if len(f.alerts) != before+1 {
		t.Error("a forgotten address was not told again")
	}
}

func TestAStandbyKeepsSignInsForItsPromotion(t *testing.T) {
	s, f, d, _ := signInsFor()
	ctx := context.Background()
	d.standby = true
	for range maxUnwritten + 10 {
		s.record(ctx, d, api.SignInEvent{Kind: api.SignInLogout, UserID: "u1", Name: "An"})
	}
	if len(f.entries) != 0 || len(s.unwritten) != maxUnwritten {
		t.Fatalf("%d written, %d kept", len(f.entries), len(s.unwritten))
	}
	d.standby = false
	s.promoted(ctx, d)
	if len(f.entries) != maxUnwritten || len(s.unwritten) != 0 {
		t.Fatalf("%d written after promotion", len(f.entries))
	}
}

func TestSignInsReachTheAuditLog(t *testing.T) {
	h := startHub(t, func(c *Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")} })
	b := h.browser()
	codes := b.setup(h.code, "An")
	b.call("POST", "/logout", map[string]any{})
	b.login()

	status, _ := b.request("POST", "/login/finish", []byte(`{"assertion":{}}`), nil)
	if status < 400 {
		t.Fatalf("an empty assertion signed in: %d", status)
	}
	// A wrong answer to the step-up.
	status, _ = b.request("PUT", "/settings", []byte(`{"detect":{"auto_freeze":true}}`),
		map[string]string{"X-Warden-Step-Up": "x", "X-Warden-Assertion": "e30"})
	if status != 403 {
		t.Fatalf("step-up: %d", status)
	}

	// 200 addresses that know nothing try the door and the codes.
	for i := range 200 {
		from := map[string]string{"X-Forwarded-For": "203.0.113." + strconv.Itoa(i)}
		stranger := h.browser()
		for range 3 {
			stranger.request("POST", "/login/begin", []byte(`{}`), from)
		}
		stranger.request("POST", "/login/recovery/begin", []byte(`{"code":"wrong"}`), from)
	}
	// The owner still gets in from the address they have used.
	b.login()
	// And recovers from one the hub has never seen.
	other := h.browser()
	away := map[string]string{"X-Forwarded-For": "198.51.100.9"}
	code, _ := codes[0].(string)
	body, err := json.Marshal(map[string]string{"code": code})
	must(t, err)
	status, out := other.request("POST", "/login/recovery/begin", body, away)
	if status != 200 {
		t.Fatalf("recovery from a new address: %d %v", status, out)
	}
	body, err = json.Marshal(map[string]any{"credential": other.register(out["creation_options"])})
	must(t, err)
	if status, out = other.request("POST", "/login/recovery/finish", body, away); status != 204 {
		t.Fatalf("finish recovery: %d %v", status, out)
	}
	other.login()

	var text strings.Builder
	seen := map[string]int{}
	cursor := ""
	for range 20 {
		page := other.call("GET", "/audit?limit=100"+cursor, nil)
		items, _ := page["items"].([]any)
		for _, v := range items {
			for _, x := range object(v) {
				if s, ok := x.(string); ok {
					text.WriteString(s + "\n")
					seen[s]++
				}
			}
		}
		next, _ := page["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = "&cursor=" + next
	}
	for _, action := range []string{api.SignInSetup, api.SignInAccepted, api.SignInRefused, api.SignInLogout,
		api.SignInRecovery, api.SignInStepUpRefused, api.SignInSessionsRevoked} {
		if seen[action] == 0 {
			t.Errorf("no %s entry in:\n%s", action, text.String())
		}
	}
	if n := seen[api.SignInRefused]; n > maxRefusers+1 {
		t.Errorf("%d refusal entries", n)
	}
	if !strings.Contains(text.String(), "address 198.51.100.9") {
		t.Error("no client address")
	}
	_, token, _ := strings.Cut(other.cookie, "=")
	for _, secret := range []string{code, h.code, token} {
		if strings.Contains(text.String(), secret) {
			t.Error("a secret reached the audit log")
		}
	}
}
