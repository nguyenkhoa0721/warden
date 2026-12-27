package cloudflare_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"warden/internal/hub/adapter/cloudflare"
)

type body string

func (b body) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
}

func FuzzRanges(f *testing.F) {
	f.Add(`{"success":true,"result":{"etag":"e","ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22","141.101.64.0/18","162.158.0.0/15","104.16.0.0/13"],"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32","2a06:98c0::/29"]}}`)
	f.Add(`{"success":true,"result":{"ipv4_cidrs":["0.0.0.0/0","::ffff:1.2.3.4/120"],"ipv6_cidrs":["fe80::%eth0/64"]}}`)
	f.Add(`{"success":true,"result":null}`)
	f.Fuzz(func(t *testing.T, b string) {
		c := cloudflare.NewClient(cloudflare.Config{HTTP: &http.Client{Transport: body(b)}})
		r, err := c.FetchRanges(context.Background())
		if err != nil || cloudflare.Validate(r, nil) != nil {
			return
		}
		for _, p := range r.IPv4 {
			if !p.Addr().Is4() || p.Bits() < 12 || p.Addr().IsPrivate() || p.Addr().IsLoopback() {
				t.Fatalf("accepted %v", p)
			}
		}
		for _, p := range r.IPv6 {
			if !p.Addr().Is6() || p.Bits() < 24 || p.Addr().IsPrivate() || p.Addr().IsLoopback() {
				t.Fatalf("accepted %v", p)
			}
		}
	})
}
