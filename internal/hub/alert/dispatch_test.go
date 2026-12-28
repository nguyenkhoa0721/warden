package alert_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"warden/internal/hub/alert"
)

type fake struct {
	name  string
	mu    sync.Mutex
	fail  int // failures left; negative means always
	got   chan alert.Message
	tried chan struct{}
	n     int
}

func newFake(name string, fail int) *fake {
	return &fake{name: name, fail: fail, got: make(chan alert.Message, 100), tried: make(chan struct{}, 1000)}
}

func (f *fake) Name() string { return f.name }

func (f *fake) Send(_ context.Context, m alert.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	select {
	case f.tried <- struct{}{}:
	default:
	}
	if f.fail != 0 {
		if f.fail > 0 {
			f.fail--
		}
		return errors.New("down")
	}
	f.got <- m
	return nil
}

func (f *fake) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.n }

type clock struct {
	mu   sync.Mutex
	now  time.Time
	tick chan time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.now = c.now.Add(d) }
func (c *clock) After(d time.Duration) <-chan time.Time {
	if d == 30*time.Second {
		return c.tick
	}
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func start(t *testing.T, o alert.Options) (*alert.Dispatcher, *clock) {
	t.Helper()
	c := &clock{now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC), tick: make(chan time.Time)}
	o.Now, o.After, o.HubOrigin = c.Now, c.After, "https://a.warden.example.com"
	d, err := alert.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return d, c
}

func recv(t *testing.T, f *fake) alert.Message {
	t.Helper()
	select {
	case m := <-f.got:
		return m
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: nothing delivered", f.name)
		return alert.Message{}
	}
}

func TestRoutingRetryAndFallback(t *testing.T) {
	a, b, c := newFake("a", 2), newFake("b", -1), newFake("c", 0)
	d, _ := start(t, alert.Options{Routes: []alert.Route{{a, alert.Warning}, {b, alert.Critical}, {c, alert.Critical}}})
	if err := d.Notify(alert.Alert{Severity: alert.Warning, Title: "disk"}); err != nil {
		t.Fatal(err)
	}
	recv(t, a)
	if a.count() != 3 || b.count() != 0 || c.count() != 0 {
		t.Fatalf("attempts %d %d %d", a.count(), b.count(), c.count())
	}
}

func TestCriticalReachesTwoChannels(t *testing.T) {
	a, b, c := newFake("a", 0), newFake("b", -1), newFake("c", 0)
	d, _ := start(t, alert.Options{Routes: []alert.Route{{a, alert.Info}, {b, alert.Info}, {c, alert.Critical + 1}}})
	d.Notify(alert.Alert{Severity: alert.Critical, Title: "trap"})
	recv(t, a)
	recv(t, c)
	if b.count() != 3 {
		t.Errorf("b tried %d times", b.count())
	}
}

func TestDedupAndQuietHours(t *testing.T) {
	a := newFake("a", 0)
	d, c := start(t, alert.Options{
		Routes: []alert.Route{{a, alert.Info}},
		Quiet:  alert.QuietHours{Start: 11 * time.Hour, End: 13 * time.Hour},
	})
	d.Notify(alert.Alert{Severity: alert.Warning, Key: "low", Title: "held"})
	d.Notify(alert.Alert{Severity: alert.Critical, Key: "k", Title: "now"})
	d.Notify(alert.Alert{Severity: alert.Critical, Key: "k", Title: "now"})
	if m := recv(t, a); m.Title != "now" {
		t.Fatalf("got %q during quiet hours", m.Title)
	}
	c.add(2 * time.Hour)
	c.tick <- c.Now()
	if m := recv(t, a); m.Title != "held" {
		t.Fatalf("got %q", m.Title)
	}
	d.Notify(alert.Alert{Severity: alert.Critical, Key: "k", Title: "again"})
	if m := recv(t, a); m.Repeats != 1 {
		t.Errorf("repeats = %d", m.Repeats)
	}
}

func TestQueueBoundedAndCriticalSeparate(t *testing.T) {
	d, err := alert.New(alert.Options{HubOrigin: "https://h.example", QueueSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Notify(alert.Alert{Severity: alert.Info, Title: "1"}); err != nil {
		t.Fatal(err)
	}
	if err := d.Notify(alert.Alert{Severity: alert.Info, Title: "2"}); !errors.Is(err, alert.ErrQueueFull) {
		t.Fatalf("err = %v", err)
	}
	if err := d.Notify(alert.Alert{Severity: alert.Critical, Title: "3"}); err != nil {
		t.Fatal(err)
	}
}

func TestWeeklyAndManualTest(t *testing.T) {
	a, b := newFake("a", 0), newFake("b", -1)
	reported := make(chan []alert.Result, 1)
	d, c := start(t, alert.Options{
		Routes: []alert.Route{{a, alert.Critical}, {b, alert.Critical}},
		OnTest: func(_ time.Time, r []alert.Result) { reported <- r },
	})
	c.add(8 * 24 * time.Hour)
	c.tick <- c.Now()
	r := <-reported
	recv(t, a)
	if r[0].Err != nil || r[1].Err == nil {
		t.Fatalf("results %v", r)
	}
	s := d.Status()
	if s[0].TestFailed || !s[1].TestFailed || s[1].LastError == "" {
		t.Errorf("status %+v", s)
	}
	if len(d.Test(context.Background())) != 2 {
		t.Error("manual test")
	}
}

func TestHostileContent(t *testing.T) {
	a := newFake("a", 0)
	d, _ := start(t, alert.Options{Routes: []alert.Route{{a, alert.Info}}})
	d.Notify(alert.Alert{Severity: alert.Critical, Title: "x\r\nBcc: e@evil.tld\x1b[2J\u202e",
		Body: strings.Repeat("é\x00", 5000), Fields: make([]alert.Field, 500), Path: "//evil.tld/x"})
	m := recv(t, a)
	if strings.ContainsAny(m.Title, "\r\n\x1b\u202e") || strings.Contains(m.Body, "\x00") {
		t.Errorf("control characters kept: %q", m.Title)
	}
	if len([]rune(m.Body)) > 1500 || len(m.Fields) > 12 || m.Link != "" {
		t.Errorf("not bounded: %d %d %q", len([]rune(m.Body)), len(m.Fields), m.Link)
	}
	for i, p := range []string{"/incidents/1", "@evil.tld", "/a b", `/\evil.tld`, "https://evil.tld"} {
		d.Notify(alert.Alert{Severity: alert.Critical, Title: p, Path: p})
		got := recv(t, a).Link
		if want := map[bool]string{true: "https://a.warden.example.com" + p}[i == 0]; got != want {
			t.Errorf("link(%q) = %q", p, got)
		}
	}
}

func TestOriginRefused(t *testing.T) {
	for _, o := range []string{"", "http://h", "https://h/path", "https://u@h", "https://h/"} {
		if _, err := alert.New(alert.Options{HubOrigin: o}); err == nil {
			t.Errorf("%q accepted", o)
		}
	}
}

func TestAChannelNeverGetsLessThanItsLevel(t *testing.T) {
	a := newFake("a", 0)
	d, _ := start(t, alert.Options{Routes: []alert.Route{{a, alert.Critical}}})
	d.Notify(alert.Alert{Severity: alert.Warning, Title: "disk"})
	d.Notify(alert.Alert{Severity: alert.Critical, Title: "trap"})
	if m := recv(t, a); m.Title != "trap" || a.count() != 1 {
		t.Fatalf("got %q after %d attempts", m.Title, a.count())
	}
	// The test button still reaches it, at whatever level.
	if r := d.Test(context.Background()); len(r) != 1 || r[0].Err != nil {
		t.Fatalf("%v", r)
	}
}
