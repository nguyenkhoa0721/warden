// Package watch holds what every watcher shares: the event emitter, a confined
// view of the filesystem, baselines and change notification. The watchers that
// turn what happens on a server into events live in its subpackages.
package watch

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

// Watcher observes one aspect of a server until its context ends.
type Watcher interface {
	Name() string
	Run(ctx context.Context, emit Emit) error
}

// Emit receives an event. Implementations must be safe for concurrent use.
type Emit func(*wardenv1.Event)

// Attribute keys only watchers set.
const (
	AttrSuppressed = "suppressed" // how many events of this kind were dropped
	AttrChange     = "change"     // "added", "modified" or "removed"
	AttrMode       = "mode"
	AttrOldMode    = "old_mode"
	AttrUID        = "uid"
	AttrGID        = "gid"
)

// Info, High and Critical build an event without ID or time; the Emitter adds
// both.
func Info(kind, subject string, attrs map[string]string) *wardenv1.Event {
	return event(wardenv1.Severity_SEVERITY_INFO, kind, subject, attrs)
}

// High builds an event for an indicator.
func High(kind, subject string, attrs map[string]string) *wardenv1.Event {
	return event(wardenv1.Severity_SEVERITY_HIGH, kind, subject, attrs)
}

// Critical builds an event that needs a person now.
func Critical(kind, subject string, attrs map[string]string) *wardenv1.Event {
	return event(wardenv1.Severity_SEVERITY_CRITICAL, kind, subject, attrs)
}

func event(s wardenv1.Severity, kind, subject string, attrs map[string]string) *wardenv1.Event {
	if attrs == nil {
		attrs = map[string]string{}
	}
	return &wardenv1.Event{Kind: kind, Severity: s, Subject: subject, Attributes: attrs}
}

// Default rate limit for each event kind and source.
const (
	DefaultBurst     = 100
	DefaultPerMinute = 60
)

const (
	maxKinds = 64
	// Buckets for unprivileged sources; beyond this they share one per kind.
	maxSourceBuckets = 512
	otherSources     = "other"
	// What is remembered of suppressed subjects, separately for system and
	// unprivileged sources so that neither can use up the other's share.
	maxSubjects     = 128
	maxSubjectBytes = 512 << 10
	subjectChunks   = 8
)

// Attribute keys of a suppression summary.
const (
	AttrSubjects        = "subjects"         // and subjects_2 to subjects_8
	AttrSubjectsOmitted = "subjects_omitted" // events whose subject did not fit
)

// bucketKey separates what root or the system does from what each user or
// container does, so that none of the latter can use up another's budget.
type bucketKey struct{ kind, source string }

type bucket struct {
	tokens     float64
	last       time.Time
	suppressed uint64
	omitted    uint64
	subjects   []string
	seen       map[string]bool
	severity   wardenv1.Severity
}

// Emitter finishes events and limits how fast each kind leaves the host.
type Emitter struct {
	out       Emit
	now       func() time.Time
	burst     float64
	perMinute float64

	mu      sync.Mutex
	buckets map[bucketKey]*bucket
	sources int    // buckets with a source
	held    [2]int // subject bytes held: system, others
}

// NewEmitter returns an Emitter writing to out. Zero limits mean the defaults.
func NewEmitter(out Emit, now func() time.Time, burst, perMinute int) *Emitter {
	if burst <= 0 {
		burst = DefaultBurst
	}
	if perMinute <= 0 {
		perMinute = DefaultPerMinute
	}
	return &Emitter{out: out, now: now, burst: float64(burst), perMinute: float64(perMinute), buckets: map[bucketKey]*bucket{}}
}

// sourceOf names who can cause more of this event; empty for root and the
// system. The user name of a failed login is the attacker's choice and is not
// used.
func sourceOf(ev *wardenv1.Event) string {
	a := ev.Attributes
	if c := a[core.AttrContainerID]; c != "" {
		return "c:" + c
	}
	if uid := a[AttrUID]; uid != "" && uid != "0" {
		return "u:" + uid
	}
	switch ev.Kind {
	case core.EventLoginSucceeded, core.EventLoginEnded, core.EventSudo:
		user := a[core.AttrUser]
		if by := a[core.AttrParent]; by != "" && by != "uid:0" {
			user = by // su: who ran it
		}
		if user != "" && user != "root" {
			return "n:" + user
		}
	}
	return ""
}

// Emit sanitizes ev, gives it an ID and a time, and forwards it unless its
// budget is used up, in which case it is counted and its subject kept for the
// summary.
func (e *Emitter) Emit(ev *wardenv1.Event) {
	sanitize(ev)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	k := bucketKey{ev.Kind, sourceOf(ev)}
	b := e.bucket(&k, now)
	if b == nil {
		return
	}
	if b.tokens < 1 {
		e.suppress(k, b, ev)
		return
	}
	e.summarize(k, b, now)
	b.tokens--
	e.send(ev, now)
}

func (e *Emitter) suppress(k bucketKey, b *bucket, ev *wardenv1.Event) {
	b.suppressed++
	b.severity = max(b.severity, ev.Severity)
	if b.seen[ev.Subject] {
		return
	}
	share := &e.held[min(len(k.source), 1)]
	if len(b.subjects) >= maxSubjects || *share+len(ev.Subject) > maxSubjectBytes {
		b.omitted++
		return
	}
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	b.seen[ev.Subject] = true
	b.subjects = append(b.subjects, ev.Subject)
	*share += len(ev.Subject)
}

// Flush reports what was suppressed for sources that have quietened down.
func (e *Emitter) Flush() { e.flush(false) }

func (e *Emitter) flush(all bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for k := range e.buckets {
		k := k
		if b := e.bucket(&k, now); all || b.tokens >= 1 {
			e.summarize(k, b, now)
		}
	}
}

// Run flushes summaries once a minute, and all of them when ctx ends.
func (e *Emitter) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			e.flush(true)
			return
		case <-t.C:
			e.Flush()
		}
	}
}

// bucket returns the bucket for k, which it may move to the shared one.
func (e *Emitter) bucket(k *bucketKey, now time.Time) *bucket {
	b := e.buckets[*k]
	if b == nil {
		if k.source != "" && k.source != otherSources && e.sources >= maxSourceBuckets {
			e.evictIdle(now)
			if e.sources >= maxSourceBuckets {
				k.source = otherSources
				b = e.buckets[*k]
			}
		}
	}
	if b == nil {
		if len(e.buckets)-e.sources >= 2*maxKinds {
			return nil
		}
		b = &bucket{tokens: e.burst, last: now}
		e.buckets[*k] = b
		if k.source != "" && k.source != otherSources {
			e.sources++
		}
	}
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(e.burst, b.tokens+d.Minutes()*e.perMinute)
		b.last = now
	}
	return b
}

// evictIdle forgets buckets that a new one would be no different from.
func (e *Emitter) evictIdle(now time.Time) {
	for k, b := range e.buckets {
		if k.source != "" && k.source != otherSources && b.suppressed == 0 &&
			b.tokens+now.Sub(b.last).Minutes()*e.perMinute >= e.burst {
			delete(e.buckets, k)
			e.sources--
		}
	}
}

// summarize reports the suppressed events of a bucket with their subjects, so
// that none vanishes without a trace.
func (e *Emitter) summarize(k bucketKey, b *bucket, now time.Time) {
	if b.suppressed == 0 {
		return
	}
	count := strconv.FormatUint(b.suppressed, 10)
	attrs := map[string]string{AttrSuppressed: count}
	switch source, id, _ := strings.Cut(k.source, ":"); source {
	case "c":
		attrs[core.AttrContainerID] = id
	case "u":
		attrs[AttrUID] = id
	}
	omitted, chunk, text := b.omitted, 1, ""
	put := func() {
		key := AttrSubjects
		if chunk > 1 {
			key += "_" + strconv.Itoa(chunk)
		}
		if text != "" {
			attrs[key] = text
		}
		chunk, text = chunk+1, ""
	}
	for _, s := range b.subjects {
		e.held[min(len(k.source), 1)] -= len(s)
		if text != "" && len(text)+3+len(s) > core.MaxAttributeBytes {
			put()
		}
		switch {
		case chunk > subjectChunks:
			omitted++
		case text == "":
			text = s
		default:
			text += " | " + s
		}
	}
	if chunk <= subjectChunks {
		put()
	}
	if omitted > 0 {
		attrs[AttrSubjectsOmitted] = strconv.FormatUint(omitted, 10)
	}
	s := event(b.severity, k.kind, "suppressed "+count, attrs)
	b.suppressed, b.omitted, b.subjects, b.seen, b.severity = 0, 0, nil, nil, 0
	b.tokens--
	e.send(s, now)
}

func (e *Emitter) send(ev *wardenv1.Event, now time.Time) {
	if ev.Id == "" {
		id, err := uuid.NewV7()
		if err != nil {
			return
		}
		ev.Id = id.String()
	}
	if ev.At == nil {
		ev.At = timestamppb.New(now)
	}
	e.out(ev)
}

func sanitize(ev *wardenv1.Event) {
	ev.Subject = Clean(ev.Subject, core.MaxAttributeBytes)
	keys := make([]string, 0, len(ev.Attributes))
	for k := range ev.Attributes {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	attrs := make(map[string]string, min(len(keys), core.MaxAttributes))
	for _, k := range keys {
		if len(attrs) == core.MaxAttributes {
			break
		}
		if v := Clean(ev.Attributes[k], core.MaxAttributeBytes); v != "" {
			attrs[Clean(k, 64)] = v
		}
	}
	ev.Attributes = attrs
}

// Clean makes untrusted text safe to store and show: valid UTF-8, without
// control or formatting characters, at most limit bytes.
func Clean(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
