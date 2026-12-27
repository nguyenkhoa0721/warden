package api

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestClientAddressBehindAProxy(t *testing.T) {
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}
	for name, c := range map[string]struct {
		peer      string
		forwarded []string
		want      string
	}{
		"direct client cannot claim another": {"203.0.113.5:1", []string{"198.51.100.1"}, "203.0.113.5"},
		"proxy":                              {"127.0.0.1:1", []string{"198.51.100.1"}, "198.51.100.1"},
		"rightmost wins":                     {"127.0.0.1:1", []string{"10.0.0.1, 198.51.100.1"}, "198.51.100.1"},
		"two headers":                        {"127.0.0.1:1", []string{"10.0.0.1", "198.51.100.1"}, "198.51.100.1"},
		"nonsense":                           {"127.0.0.1:1", []string{"<script>"}, "127.0.0.1"},
		"nothing":                            {"127.0.0.1:1", nil, "127.0.0.1"},
		"mapped":                             {"[::ffff:127.0.0.1]:1", []string{"2001:db8::1"}, "2001:db8::1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		for _, v := range c.forwarded {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientIP(r).String(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if ipKey(netip.MustParseAddr("2001:db8::1")) != ipKey(netip.MustParseAddr("2001:db8::ffff")) {
		t.Error("one IPv6 /64 is limited as two clients")
	}
}

func TestLimitersAreBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	k := keyed{rate: 1, burst: 2, max: 10}
	if !k.allow("a", now) || !k.allow("a", now) || k.allow("a", now) {
		t.Fatal("burst not held")
	}
	for i := range 100 {
		k.allow(strings.Repeat("x", i+1), now)
	}
	if len(k.m) > 10 {
		t.Fatalf("%d limiters kept", len(k.m))
	}
}

func TestBrokerDropsSlowClientsAndBoundsThem(t *testing.T) {
	b := NewBroker(BrokerOptions{MaxClients: 3, MaxPerUser: 2, Buffer: 2})
	slow, err := b.subscribe("a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.subscribe("a", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.subscribe("a", nil); err == nil {
		t.Fatal("per user bound")
	}
	if _, err := b.subscribe("b", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.subscribe("c", nil); err == nil {
		t.Fatal("total bound")
	}
	b.Publish("server", "1")
	b.Publish("secret", "1") // not a kind of the stream
	b.Publish("server", strings.Repeat("x", 500))
	b.Publish("server", "2\n\ndata: forged")
	if frame := string(<-slow.events); frame != "event: server\ndata: {\"id\":\"1\"}\n\n" {
		t.Fatalf("frame %q", frame)
	}
	if frame := string(<-slow.events); strings.Count(frame, "\n") != 3 {
		t.Fatalf("an ID broke the frame: %q", frame)
	}
	for range 3 {
		b.Publish("ban", "3")
	}
	if b.Clients() != 0 {
		t.Fatalf("%d slow clients kept", b.Clients())
	}
	b.unsubscribe(slow) // already dropped
	b.Close()
	if _, err := b.subscribe("a", nil); err == nil {
		t.Fatal("subscribed to a closed broker")
	}
}

func TestPanicsAreContainedAndSecretsStayOutOfTheLog(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{limits: NewLimits(LimitOptions{}), hosts: map[string]bool{"hub.test": true},
		mux: http.NewServeMux(), log: slog.New(slog.NewTextHandler(&logs, nil))}
	s.mux.HandleFunc("POST /api/v1/hooks/coolify/{secret}", func(http.ResponseWriter, *http.Request) { panic("boom") })
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "https://hub.test/api/v1/hooks/coolify/verysecretvalue?code=alsosecret", nil)
	s.ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"internal"`) ||
		strings.Contains(w.Body.String(), "boom") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if strings.Contains(logs.String(), "verysecretvalue") || strings.Contains(logs.String(), "alsosecret") {
		t.Fatalf("log holds a secret: %s", logs.String())
	}
}

func TestStrictDecoding(t *testing.T) {
	var v struct {
		A string `json:"a"`
	}
	for body, accepted := range map[string]bool{
		``: true, `{}`: true, `{"a":"x"}`: true, `{"b":1}`: false, `{"a":"x"}{}`: false, `{"a":1}`: false, `[`: false,
	} {
		if err := parse([]byte(body), &v); (err == nil) != accepted {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func FuzzClientChallenge(f *testing.F) {
	data := base64.RawURLEncoding.EncodeToString([]byte(`{"challenge":"abc"}`))
	f.Add([]byte(`{"rawId":"AAAA","response":{"clientDataJSON":"` + data + `","userHandle":"x"}}`))
	f.Add([]byte(`{"response":null}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) { clientChallenge(b) })
}
