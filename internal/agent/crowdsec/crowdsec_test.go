package crowdsec

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type server struct {
	answers []string // "" answers 500
	queries []string
	keys    []string
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.queries = append(s.queries, r.URL.Path+"?"+r.URL.RawQuery)
	s.keys = append(s.keys, r.Header.Get("X-Api-Key"))
	a := ""
	if len(s.answers) > 0 {
		a, s.answers = s.answers[0], s.answers[1:]
	}
	if a == "" {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	io.WriteString(w, a)
}

func client(t *testing.T, url string, opt Options) *Client {
	t.Helper()
	opt.URL = url
	opt.KeyFile = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(opt.KeyFile, []byte("k3y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opt.Now = func() time.Time { return time.Unix(1000, 0) }
	c, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func cidrs(u Update) string {
	var out []string
	for _, b := range u.Add {
		out = append(out, "+"+b.Cidr+":"+b.Origin)
	}
	for _, b := range u.Community {
		out = append(out, "c"+b.Cidr+":"+b.Origin)
	}
	for _, r := range u.Remove {
		out = append(out, "-"+r)
	}
	return strings.Join(out, " ")
}

func d(id, origin, typ, scope, value, duration string) string {
	return `{"id":` + id + `,"origin":"` + origin + `","type":"` + typ + `","scope":"` + scope + `","value":"` + value + `","duration":"` + duration + `","scenario":"ssh-bf"}`
}

func TestStream(t *testing.T) {
	s := &server{answers: []string{
		`{"new":[` + strings.Join([]string{
			d("1", "crowdsec", "ban", "Ip", "203.0.113.1", "4h0m0s"),
			d("2", "cscli", "ban", "Ip", "203.0.113.1", "1000h"),
			d("3", "CAPI", "ban", "Range", "198.51.100.77/24", "1h"),
			d("4", "lists", "ban", "Ip", "2001:db8::1", "1h"),
			d("5", "crowdsec", "captcha", "Ip", "203.0.113.2", "1h"),
			d("6", "crowdsec", "ban", "Country", "VN", "1h"),
			d("7", "crowdsec", "ban", "Range", "0.0.0.0/0", "1h"),
			d("8", "crowdsec", "ban", "Ip", "127.0.0.1", "1h"),
			d("9", "crowdsec", "ban", "Ip", "203.0.113.3", "-5m"),
			d("10", "crowdsec", "ban", "Ip", "x; flush", "1h"),
		}, ",") + `],"deleted":null}`,
		`{"new":null,"deleted":[` + d("1", "crowdsec", "ban", "Ip", "203.0.113.1", "-1s") + `]}`,
		`{"deleted":[` + d("2", "cscli", "ban", "Ip", "203.0.113.1", "-1s") + `,` + d("99", "crowdsec", "ban", "Ip", "192.0.2.9", "-1s") + `]}`,
		"",
		`{"new":[],"deleted":[]}`,
		`{"new":[`,
		`{}`,
	}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	c := client(t, ts.URL, Options{})
	ctx := context.Background()

	u, err := c.Poll(ctx)
	if err != nil || !u.Full {
		t.Fatal(err)
	}
	want := "+203.0.113.1/32:crowdsec c198.51.100.0/24:community c2001:db8::1/128:community"
	if cidrs(u) != want {
		t.Fatal(cidrs(u))
	}
	if got := u.Add[0].ExpiresAt.AsTime(); !got.Equal(time.Unix(1000, 0).Add(MaxBanDuration)) {
		t.Fatal(got)
	}
	steps := []struct {
		fail, full bool
		want       string
	}{
		{want: ""}, // the other decision still covers the address
		{want: "-192.0.2.9/32 -203.0.113.1/32"},
		{fail: true},
		{full: true},
		{fail: true}, // cut off
		{full: true},
	}
	for i, step := range steps {
		u, err := c.Poll(ctx)
		if (err != nil) != step.fail || u.Full != step.full || cidrs(u) != step.want {
			t.Fatal(i, err, u.Full, cidrs(u))
		}
	}
	for i, startup := range []bool{true, false, false, false, true, false, true} {
		if strings.Contains(s.queries[i], "startup=true") != startup || !strings.HasPrefix(s.queries[i], "/v1/decisions/stream?") || s.keys[i] != "k3y" {
			t.Fatal(i, s.queries[i], s.keys[i])
		}
	}
}

func TestRunBacksOffAndResyncs(t *testing.T) {
	s := &server{answers: []string{"", "", `{}`, `{"new":[` + d("1", "crowdsec", "ban", "Ip", "203.0.113.1", "1h") + `]}`, `{}`}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var waits []time.Duration
	c := client(t, ts.URL, Options{Wait: func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if len(waits) == 5 {
			cancel()
		}
		return ctx.Err()
	}})
	applied := 0
	err := c.Run(ctx, func(context.Context, Update) error {
		applied++
		if applied == 2 {
			return errors.New("nft")
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || applied != 3 {
		t.Fatal(err, applied)
	}
	for i, base := range []time.Duration{20, 40, 10, 20, 10} {
		base *= time.Second
		if waits[i] < base*9/10 || waits[i] > base*11/10 {
			t.Error(i, waits[i])
		}
	}
	if !strings.Contains(s.queries[4], "startup=true") {
		t.Error("no resync after a failed apply", s.queries)
	}
}

func TestRefusals(t *testing.T) {
	for _, u := range []string{"http://10.0.0.1:8080", "http://example.com", "file:///x", "http://u:p@127.0.0.1", "http://127.0.0.1.example.com"} {
		if _, err := New(Options{URL: u, KeyFile: "k"}); err == nil {
			t.Error(u)
		}
	}
	// A redirect must not carry the key elsewhere.
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	ts := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer ts.Close()
	c := client(t, ts.URL, Options{})
	if _, err := c.Poll(context.Background()); err == nil || hit {
		t.Fatal(err, hit)
	}
	if err := os.WriteFile(c.opt.KeyFile, []byte("a\nb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(context.Background()); err == nil {
		t.Fatal("bad key accepted")
	}
}

func FuzzTarget(f *testing.F) {
	f.Add("Ip", "::ffff:1.2.3.4")
	f.Add("Range", "10.0.0.0/8")
	f.Fuzz(func(t *testing.T, scope, value string) {
		p, ok := target(decision{Type: "ban", Scope: scope, Value: value})
		if ok && (!p.IsValid() || p.Bits() < 8 || p != p.Masked()) {
			t.Fatal(value, p)
		}
	})
}
