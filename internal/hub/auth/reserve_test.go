package auth_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"warden/internal/hub/auth"
)

func TestStrangersCannotUseUpTheOwnersShare(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a, err := auth.New(auth.Config{RPID: "example.com", Origin: "https://hub.example.com",
		Origins: []string{"https://hub.example.com"}, Users: noUsers{}, Sessions: noSessions{}, Now: func() time.Time { return now },
		Known: func(ip string) bool { return ip == "198.51.100.1" || ip == "2001:db8:1::/64" }})
	if err != nil {
		t.Fatal(err)
	}
	var refused int
	for i := range 200 {
		for range 10 {
			if _, err := a.BeginLogin("203.0.113." + strconv.Itoa(i)); errors.Is(err, auth.ErrRateLimited) {
				refused++
			}
		}
	}
	if refused == 0 {
		t.Fatal("strangers have no total limit")
	}
	if _, err := a.BeginLogin("192.0.2.200"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("another stranger: %v", err)
	}
	for _, known := range []string{"198.51.100.1", "2001:db8:1::/64"} {
		if _, err := a.BeginLogin(known); err != nil {
			t.Errorf("%s: %v", known, err)
		}
	}

	codes := auth.NewAddressLimiter(func() time.Time { return now })
	for i := range 200 {
		for range 20 {
			codes.Allow("203.0.113." + strconv.Itoa(i))
		}
	}
	if codes.Allow("203.0.113.1") || !codes.Allow("192.0.2.200") {
		t.Error("codes are limited by address only")
	}
	// Each IPv6 /64, as the API writes it, is its own address.
	for range 20 {
		codes.Allow("2001:db8:2::/64")
	}
	if codes.Allow("2001:db8:2::1") || !codes.Allow("2001:db8:3::/64") {
		t.Error("IPv6 prefixes share a bucket")
	}
}

type noUsers struct{ auth.Users }

func (noUsers) User(context.Context, string) (auth.User, error) { return auth.User{}, auth.ErrNotFound }

type noSessions struct{ auth.Sessions }
