package alert

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"sync"
	"time"
)

// Route sends alerts of at least MinSeverity to a channel. A channel below the
// threshold gets nothing, except that a critical alert still tries it when
// fewer than two others accept.
type Route struct {
	Channel     Channel
	MinSeverity Severity
}

// QuietHours is a daily window in which only critical alerts are sent. Start
// and End are offsets from midnight; equal values turn it off.
type QuietHours struct {
	Start    time.Duration
	End      time.Duration
	Location *time.Location // UTC when nil
}

// Contains reports whether t falls in the window, which may cross midnight.
func (q QuietHours) Contains(t time.Time) bool {
	if q.Start == q.End {
		return false
	}
	loc := q.Location
	if loc == nil {
		loc = time.UTC
	}
	t = t.In(loc)
	d := time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute + time.Duration(t.Second())*time.Second
	if q.Start < q.End {
		return d >= q.Start && d < q.End
	}
	return d >= q.Start || d < q.End
}

// Result is one channel's outcome.
type Result struct {
	Channel string
	Err     error
}

// ChannelStatus is what the UI shows about a channel.
type ChannelStatus struct {
	Name        string
	LastSuccess time.Time
	LastError   string
	LastErrorAt time.Time
	LastTest    time.Time
	TestFailed  bool
}

// PendingAlert is a critical alert that has not yet reached enough channels.
type PendingAlert struct {
	Message   Message  // Message.ID identifies the record
	Key       []byte   // deduplication key
	Delivered []string // channels that have accepted it
	QueuedAt  time.Time
}

// Persistence keeps pending critical alerts across restarts. Delivery is at
// least once: a crash between a send and the save that records it repeats it.
type Persistence interface {
	// SaveAlert inserts the record or replaces the one with the same ID.
	SaveAlert(ctx context.Context, p PendingAlert) error
	// DeleteAlert removes a record; a missing one is not an error.
	DeleteAlert(ctx context.Context, id string) error
	// PendingAlerts returns every record, oldest first.
	PendingAlerts(ctx context.Context) ([]PendingAlert, error)
}

// Options configures a Dispatcher. Zero fields take the defaults.
type Options struct {
	Routes    []Route
	Quiet     QuietHours
	HubOrigin string // "https://a.warden.example.com"; links are built on it only

	Now    func() time.Time
	After  func(time.Duration) <-chan time.Time
	Logger *slog.Logger

	Store      Persistence   // nil keeps critical alerts in memory only
	RetryEvery time.Duration // 5 minutes: when a stored alert is tried again
	GiveUp     time.Duration // 24 hours after queueing

	QueueSize   int           // 256 per priority
	Workers     int           // 4
	DedupWindow time.Duration // 15 minutes
	Attempts    int           // 3 per channel
	Backoff     time.Duration // 2 seconds, doubled after each attempt

	TestEvery time.Duration // 7 days
	LastTest  time.Time     // last weekly test before this process started
	OnTest    func(at time.Time, results []Result)
}

// ErrQueueFull means the alert was dropped.
var ErrQueueFull = errors.New("alert: queue is full")

const (
	maxKeys      = 2048
	tick         = 30 * time.Second
	storeTimeout = 5 * time.Second
)

type seen struct {
	at      time.Time
	repeats int
}

// Dispatcher queues alerts and delivers them.
type Dispatcher struct {
	o        Options
	critical chan queued
	normal   chan queued

	mu     sync.Mutex
	routes []Route
	quiet  QuietHours
	keys   map[[32]byte]*seen
	held   []queued
	retry  []queued
	active map[string]bool // IDs of stored alerts this process is handling
	status map[string]*ChannelStatus
}

type queued struct {
	m         Message
	key       [32]byte
	stored    bool
	delivered []string
	queuedAt  time.Time
	notBefore time.Time
}

func (q queued) pending() PendingAlert {
	return PendingAlert{Message: q.m, Key: q.key[:], Delivered: slices.Clone(q.delivered), QueuedAt: q.queuedAt}
}

// New checks the options.
func New(o Options) (*Dispatcher, error) {
	u, err := url.Parse(o.HubOrigin)
	if err != nil || u.Scheme != "https" || u.Host == "" || o.HubOrigin != "https://"+u.Host {
		return nil, errors.New("alert: hub origin must be https://host without a path")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.After == nil {
		o.After = time.After
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.QueueSize, 256)
	def(&o.Workers, 4)
	def(&o.Attempts, 3)
	if o.DedupWindow <= 0 {
		o.DedupWindow = 15 * time.Minute
	}
	if o.Backoff <= 0 {
		o.Backoff = 2 * time.Second
	}
	if o.RetryEvery <= 0 {
		o.RetryEvery = 5 * time.Minute
	}
	if o.GiveUp <= 0 {
		o.GiveUp = 24 * time.Hour
	}
	if o.TestEvery <= 0 {
		o.TestEvery = 7 * 24 * time.Hour
	}
	if o.LastTest.IsZero() {
		o.LastTest = o.Now()
	}
	d := &Dispatcher{o: o, critical: make(chan queued, o.QueueSize), normal: make(chan queued, o.QueueSize),
		keys: map[[32]byte]*seen{}, active: map[string]bool{}, status: map[string]*ChannelStatus{}}
	d.Reconfigure(o.Routes, o.Quiet)
	return d, nil
}

// Reconfigure replaces the channels and quiet hours. Channel names must be
// unique for Status to tell them apart.
func (d *Dispatcher) Reconfigure(routes []Route, quiet QuietHours) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.routes, d.quiet = slices.Clone(routes), quiet
}

func (d *Dispatcher) message(a Alert) Message {
	if a.At.IsZero() {
		a.At = d.o.Now()
	}
	if a.Severity < Info || a.Severity > Critical {
		a.Severity = Critical // an unset severity must not be silenced
	}
	m := Message{ID: rand.Text(), Severity: a.Severity, Title: clean(a.Title, maxTitle, false),
		Body: clean(a.Body, maxBody, true), Link: link(d.o.HubOrigin, a.Path), At: a.At}
	for _, f := range a.Fields[:min(len(a.Fields), maxFields)] {
		m.Fields = append(m.Fields, Field{clean(f.Name, maxFieldName, false), clean(f.Value, maxFieldValue, false)})
	}
	return m
}

// Notify queues an alert without waiting for delivery; a critical one is first
// written to the Store, for at most five seconds. A repeat within the window is
// counted and not sent. During quiet hours anything but a critical alert waits
// for the window to end.
func (d *Dispatcher) Notify(a Alert) error {
	m := d.message(a)
	key := a.Key
	if key == "" {
		key = m.Title + "\x00" + m.Body
	}
	q := queued{m: m, key: sha256.Sum256(fmt.Appendf(nil, "%d\x00%s", m.Severity, key))}
	now := d.o.Now()
	q.queuedAt = now

	d.mu.Lock()
	if prev := d.keys[q.key]; prev != nil {
		if now.Sub(prev.at) < d.o.DedupWindow {
			prev.repeats++
			d.mu.Unlock()
			return nil
		}
		q.m.Repeats = prev.repeats
	}
	if m.Severity != Critical && d.quiet.Contains(now) {
		defer d.mu.Unlock()
		if len(d.held) >= d.o.QueueSize {
			return ErrQueueFull
		}
		d.held = append(d.held, q)
		d.remember(q.key, now)
		return nil
	}
	q.stored = m.Severity == Critical && d.o.Store != nil
	if q.stored {
		d.active[q.m.ID] = true
	}
	// Claimed before the write so that a concurrent repeat is merged.
	d.remember(q.key, now)
	d.mu.Unlock()

	if q.stored {
		if err := d.save(context.Background(), q.pending()); err != nil {
			d.o.Logger.Error("critical alert not stored", "alert_id", q.m.ID, "error", err)
			q.stored = false
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if !q.stored {
		delete(d.active, q.m.ID)
	}
	if d.push(q) {
		return nil
	}
	if q.stored && len(d.retry) < d.o.QueueSize {
		d.retry = append(d.retry, q)
		return nil
	}
	// A stored alert that does not fit is picked up after a restart.
	delete(d.keys, q.key)
	return ErrQueueFull
}

func (d *Dispatcher) save(ctx context.Context, p PendingAlert) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	return d.o.Store.SaveAlert(ctx, p)
}

func (d *Dispatcher) forget(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if err := d.o.Store.DeleteAlert(ctx, id); err != nil {
		d.o.Logger.Error("delivered alert not removed", "alert_id", id, "error", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.active, id)
}

// restore queues what an earlier process left. It reports whether the store
// could be read.
func (d *Dispatcher) restore(ctx context.Context) bool {
	if d.o.Store == nil {
		return true
	}
	cctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	list, err := d.o.Store.PendingAlerts(cctx)
	if err != nil {
		d.o.Logger.Error("stored alerts not read", "error", err)
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range list {
		if d.active[p.Message.ID] || len(d.retry) >= d.o.QueueSize {
			continue
		}
		q := queued{m: p.Message, stored: true, delivered: p.Delivered, queuedAt: p.QueuedAt}
		copy(q.key[:], p.Key)
		d.active[q.m.ID] = true
		d.remember(q.key, d.o.Now())
		if !d.push(q) {
			d.retry = append(d.retry, q)
		}
	}
	return true
}

func (d *Dispatcher) push(q queued) bool {
	ch := d.normal
	if q.m.Severity == Critical {
		ch = d.critical
	}
	select {
	case ch <- q:
		return true
	default:
		return false
	}
}

func (d *Dispatcher) remember(key [32]byte, now time.Time) {
	if len(d.keys) >= maxKeys {
		var oldest [32]byte
		var at time.Time
		for k, s := range d.keys {
			if now.Sub(s.at) >= d.o.DedupWindow {
				delete(d.keys, k)
			} else if at.IsZero() || s.at.Before(at) {
				oldest, at = k, s.at
			}
		}
		if len(d.keys) >= maxKeys {
			delete(d.keys, oldest)
		}
	}
	d.keys[key] = &seen{at: now}
}

// Run delivers queued alerts, releases held ones and sends the weekly test
// until ctx ends.
func (d *Dispatcher) Run(ctx context.Context) error {
	restored := d.restore(ctx)
	var wg sync.WaitGroup
	for range d.o.Workers {
		wg.Go(func() { d.work(ctx) })
	}
	defer wg.Wait()
	nextTest := d.o.LastTest.Add(d.o.TestEvery)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-d.o.After(tick):
		}
		if !restored {
			restored = d.restore(ctx)
		}
		d.release()
		if now := d.o.Now(); !now.Before(nextTest) && !d.quietAt(now) {
			nextTest = now.Add(d.o.TestEvery)
			results := d.Test(ctx)
			if d.o.OnTest != nil && ctx.Err() == nil {
				d.o.OnTest(now, results)
			}
		}
	}
}

func (d *Dispatcher) quietAt(t time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.quiet.Contains(t)
}

func (d *Dispatcher) release() {
	now := d.o.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.retry = slices.DeleteFunc(d.retry, func(q queued) bool {
		return !now.Before(q.notBefore) && d.push(q)
	})
	if d.quiet.Contains(now) {
		return
	}
	n := 0
	for n < len(d.held) && d.push(d.held[n]) {
		n++
	}
	d.held = slices.Delete(d.held, 0, n)
}

func (d *Dispatcher) work(ctx context.Context) {
	for ctx.Err() == nil {
		var q queued
		select {
		case q = <-d.critical:
		default:
			select {
			case <-ctx.Done():
				return
			case q = <-d.critical:
			case q = <-d.normal:
			}
		}
		d.deliver(ctx, q)
	}
}

// deliver sends to every routed channel, then tries further channels until the
// wanted number have accepted: two for critical alerts, otherwise one. A stored
// alert that falls short is tried again later, on the channels that have not
// accepted it.
func (d *Dispatcher) deliver(ctx context.Context, q queued) {
	d.mu.Lock()
	routes := d.routes
	d.mu.Unlock()
	var first, rest []Channel
	sent := len(q.delivered)
	for _, r := range routes {
		switch {
		case slices.Contains(q.delivered, r.Channel.Name()):
		case q.m.Severity >= r.MinSeverity:
			first = append(first, r.Channel)
		case q.m.Severity == Critical:
			rest = append(rest, r.Channel)
		}
	}
	// Every channel was set to hear only of worse.
	if q.m.Severity != Critical && len(first) == 0 && len(q.delivered) == 0 {
		return
	}
	want := 1
	if q.m.Severity == Critical {
		want = 2
	}
	var progress sync.Mutex
	attempt := func(c Channel) {
		if d.send(ctx, c, q.m, d.o.Attempts) != nil {
			return
		}
		progress.Lock()
		defer progress.Unlock()
		sent++
		q.delivered = append(q.delivered, c.Name())
		if q.stored {
			if err := d.save(ctx, q.pending()); err != nil {
				d.o.Logger.Warn("alert progress not stored", "alert_id", q.m.ID, "error", err)
			}
		}
	}
	var wg sync.WaitGroup
	for _, c := range first {
		wg.Go(func() { attempt(c) })
	}
	wg.Wait()
	for _, c := range rest {
		if sent >= want || ctx.Err() != nil {
			break
		}
		attempt(c)
	}
	enough := sent >= 1 && sent >= min(want, len(routes))
	switch {
	case q.stored && enough:
		d.forget(ctx, q.m.ID)
	case q.stored && ctx.Err() != nil:
		// Shutting down: the record stays for the next start.
	case q.stored && d.o.Now().Sub(q.queuedAt) >= d.o.GiveUp:
		d.o.Logger.Error("critical alert given up", "alert_id", q.m.ID)
		d.forget(ctx, q.m.ID)
	case q.stored:
		q.notBefore = d.o.Now().Add(d.o.RetryEvery)
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(d.retry) < d.o.QueueSize {
			d.retry = append(d.retry, q)
		}
	case sent == 0:
		// Let the next occurrence try again.
		d.mu.Lock()
		delete(d.keys, q.key)
		d.mu.Unlock()
		d.o.Logger.Error("alert not delivered", "severity", q.m.Severity.String(), "alert_id", q.m.ID)
	}
	if !enough && ctx.Err() == nil && sent > 0 {
		d.o.Logger.Warn("critical alert reached only one channel", "alert_id", q.m.ID)
	}
}

func (d *Dispatcher) sendAll(ctx context.Context, channels []Channel, m Message, attempts int) []Result {
	results := make([]Result, len(channels))
	var wg sync.WaitGroup
	for i, c := range channels {
		wg.Go(func() { results[i] = Result{c.Name(), d.send(ctx, c, m, attempts)} })
	}
	wg.Wait()
	return results
}

func (d *Dispatcher) send(ctx context.Context, c Channel, m Message, attempts int) error {
	wait := d.o.Backoff
	var err error
	for i := range attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-d.o.After(wait):
			}
			wait *= 2
		}
		if err = c.Send(ctx, m); err == nil {
			break
		}
		var se *SendError
		if errors.As(err, &se) && se.Permanent {
			break
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.statusOf(c.Name())
	if err == nil {
		s.LastSuccess, s.LastError, s.LastErrorAt = d.o.Now(), "", time.Time{}
	} else {
		s.LastError, s.LastErrorAt = err.Error(), d.o.Now()
		d.o.Logger.Warn("alert delivery failed", "channel", c.Name(), "error", err)
	}
	return err
}

func (d *Dispatcher) statusOf(name string) *ChannelStatus {
	s := d.status[name]
	if s == nil {
		s = &ChannelStatus{Name: name}
		d.status[name] = s
	}
	return s
}

// Test sends a test message to every channel now, ignoring routing, quiet
// hours and deduplication. Each channel gets one attempt.
func (d *Dispatcher) Test(ctx context.Context) []Result {
	d.mu.Lock()
	routes := d.routes
	d.mu.Unlock()
	channels := make([]Channel, len(routes))
	for i, r := range routes {
		channels[i] = r.Channel
	}
	m := d.message(Alert{Severity: Info, Title: "Test message", Body: "This channel receives alerts from Warden.", Path: "/"})
	results := d.sendAll(ctx, channels, m, 1)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range results {
		s := d.statusOf(r.Channel)
		s.LastTest, s.TestFailed = d.o.Now(), r.Err != nil
	}
	return results
}

// Status returns the configured channels in route order.
func (d *Dispatcher) Status() []ChannelStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]ChannelStatus, 0, len(d.routes))
	for _, r := range d.routes {
		out = append(out, *d.statusOf(r.Channel.Name()))
	}
	return out
}
