package cloudflare_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"warden/internal/hub/adapter/cloudflare"
)

var (
	v4 = []string{"173.245.48.0/20", "103.21.244.0/22", "141.101.64.0/18", "162.158.0.0/15", "104.16.0.0/13", "172.64.0.0/13"}
	v6 = []string{"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2a06:98c0::/29"}
)

func TestKeeper(t *testing.T) {
	list4, list6 := v4, v6
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"etag": "e", "ipv4_cidrs": list4, "ipv6_cidrs": list6}})
	}))
	defer srv.Close()
	client := cloudflare.NewClient(cloudflare.Config{BaseURL: srv.URL})
	path := filepath.Join(t.TempDir(), "ranges.json")
	k, err := cloudflare.NewKeeper(client, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := k.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]string{
		"empty":    {},
		"shrunken": {"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "131.0.72.0/22"},
		"default":  append([]string{"0.0.0.0/0"}, v4...),
		"wide":     append([]string{"8.0.0.0/8"}, v4...),
		"private":  append([]string{"10.0.0.0/16"}, v4...),
		"unmasked": append([]string{"173.245.48.1/20"}, v4...),
		"v6 in v4": append([]string{"2400:cb00::/32"}, v4...),
		"garbage":  append([]string{"x"}, v4...),
		"space":    {"20.0.0.0/12", "20.16.0.0/12", "20.32.0.0/12", "20.48.0.0/12", "20.64.0.0/12", "20.80.0.0/12", "20.96.0.0/12", "20.112.0.0/12", "20.128.0.0/12"},
	} {
		list4 = bad
		if err := k.Refresh(ctx); !errors.Is(err, cloudflare.ErrRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	list4, list6 = v4, []string{"::/0", "2606:4700::/32", "2803:f800::/32"}
	if err := k.Refresh(ctx); !errors.Is(err, cloudflare.ErrRejected) {
		t.Errorf("v6 default: %v", err)
	}
	reloaded, err := cloudflare.NewKeeper(client, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := reloaded.Current(); !ok || len(r.IPv4) != len(v4) {
		t.Errorf("last good list lost: %+v", r)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

type zones struct {
	level map[string]string
	fail  bool
}

func (z *zones) SecurityLevel(_ context.Context, id string) (string, error) {
	if z.fail {
		return "", errors.New("down")
	}
	return z.level[id], nil
}

func (z *zones) SetSecurityLevel(_ context.Context, id, l string) error {
	if z.fail {
		return errors.New("down")
	}
	z.level[id] = l
	return nil
}

func TestUnderAttack(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	z := &zones{level: map[string]string{a: "high", b: "low"}}
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "ua.json")
	ctx := context.Background()
	u, err := cloudflare.NewUnderAttack(z, path, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Enable(ctx, []string{a, b}, time.Hour); err != nil {
		t.Fatal(err)
	}
	// Raising again must not forget the original level.
	if err := u.Enable(ctx, []string{a}, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	z.level[b] = "medium" // changed by hand

	u, err = cloudflare.NewUnderAttack(z, path, clock, nil) // restart
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Hour)
	z.fail = true
	if u.Sweep(ctx) == nil || len(u.Active()) != 2 {
		t.Fatal("failed restore was forgotten")
	}
	z.fail = false
	if err := u.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if z.level[a] != "high" || z.level[b] != "medium" || len(u.Active()) != 0 {
		t.Errorf("levels %v, active %v", z.level, u.Active())
	}
	for _, bad := range []error{
		u.Enable(ctx, []string{"../x"}, time.Hour),
		u.Enable(ctx, []string{a}, time.Second),
		u.Enable(ctx, []string{a}, 30*24*time.Hour),
		u.Enable(ctx, nil, time.Hour),
	} {
		if bad == nil {
			t.Error("accepted")
		}
	}
}

func TestClient(t *testing.T) {
	var patched string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer SECRET" {
			w.WriteHeader(403)
			w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"bad SECRET"}]}`))
			return
		}
		if r.Method == "PATCH" {
			var b struct{ Value string }
			json.NewDecoder(r.Body).Decode(&b)
			patched = b.Value
		}
		w.Write([]byte(`{"success":true,"result":{"id":"security_level","value":"medium"}}`))
	}))
	defer srv.Close()
	id, ctx := strings.Repeat("0", 32), context.Background()
	c := cloudflare.NewClient(cloudflare.Config{Token: "SECRET", BaseURL: srv.URL})
	if l, err := c.SecurityLevel(ctx, id); err != nil || l != "medium" {
		t.Fatal(l, err)
	}
	if err := c.SetSecurityLevel(ctx, id, "under_attack"); err != nil || patched != "under_attack" {
		t.Fatal(patched, err)
	}
	if c.SetSecurityLevel(ctx, id, "nonsense") == nil {
		t.Error("bad level accepted")
	}
	_, err := cloudflare.NewClient(cloudflare.Config{Token: "wrong", BaseURL: srv.URL}).SecurityLevel(ctx, id)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("err = %v", err)
	}
}
