package login_test

import (
	"fmt"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/login"
	"warden/internal/core"
)

type pipeline struct {
	now       time.Time
	emit      watch.Emit
	delivered map[string]int
	last      *wardenv1.Event
}

// newPipeline joins the counter to a rate limited emitter as the agent does.
func newPipeline() *pipeline {
	p := &pipeline{now: time.Unix(1_800_000_000, 0), delivered: map[string]int{}}
	clock := func() time.Time { return p.now }
	out := watch.NewEmitter(func(ev *wardenv1.Event) { p.delivered[ev.Kind]++; p.last = ev }, clock, 0, 0)
	p.emit = (&login.Failures{Now: clock}).Annotate(out.Emit)
	return p
}

func (p *pipeline) line(pid int, msg string) {
	if ev := login.Parse("sshd", msg); ev != nil {
		ev.Attributes[core.AttrPID] = fmt.Sprint(pid)
		p.emit(ev)
	}
}

func (p *pipeline) fail(ip string) {
	p.line(1, "Failed password for root from "+ip+" port 5 ssh2")
}

func (p *pipeline) succeed(ip string) string {
	p.last = nil
	p.line(2, "Accepted password for root from "+ip+" port 5 ssh2")
	if p.last == nil || p.last.Kind != core.EventLoginSucceeded {
		return "not delivered"
	}
	return p.last.Attributes["recent_failures"]
}

func TestFailuresSurviveRateLimit(t *testing.T) {
	p := newPipeline()
	for range 1000 {
		p.fail("192.0.2.1")
	}
	if p.delivered[core.EventLoginFailed] >= 1000 {
		t.Fatal("failures were not limited")
	}
	if got := p.succeed("192.0.2.1"); got != "1000" {
		t.Errorf("recent_failures = %q", got)
	}
	if got := p.succeed("192.0.2.2"); got != "" {
		t.Errorf("other source has %q", got)
	}
	// A flood of failures uses up only its own budget.
	for _, kind := range []string{core.EventLoginSucceeded, core.EventTrapTouched, core.EventUserAdded,
		core.EventAuthorizedKeyAdded, core.EventMinerIndicator} {
		before := p.delivered[kind]
		p.emit(watch.Info(kind, "x", nil))
		if p.delivered[kind] != before+1 {
			t.Errorf("%s dropped", kind)
		}
	}
	p.now = p.now.Add(11 * time.Minute)
	if got := p.succeed("192.0.2.1"); got != "" {
		t.Errorf("after the window: %q", got)
	}
}

func TestFailuresFloodOfSources(t *testing.T) {
	p := newPipeline()
	for range 5 {
		p.fail("192.0.2.1")
	}
	for i := range 20000 {
		p.fail(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
		p.now = p.now.Add(10 * time.Millisecond)
	}
	if got := p.succeed("192.0.2.1"); got != "5" {
		t.Errorf("persistent source has %q", got)
	}
	// The oldest of the single attempts made way.
	if got := p.succeed("10.0.0.0"); got != "" {
		t.Errorf("evicted source has %q", got)
	}
	if got := p.succeed("10.0.78.31"); got != "1" {
		t.Errorf("newest source has %q", got)
	}
}

func TestAttemptsCountOnce(t *testing.T) {
	p := newPipeline()
	const from = " from 192.0.2.1 port 5"
	p.line(7, "Invalid user bob"+from)
	p.line(7, "Failed none for invalid user bob"+from+" ssh2")
	for range 3 {
		p.line(7, "Failed password for invalid user bob"+from+" ssh2")
	}
	p.line(8, "Invalid user eve"+from) // a key only server logs no more
	p.line(9, "Failed none for root"+from+" ssh2")
	if got := p.succeed("192.0.2.1"); got != "4" {
		t.Errorf("recent_failures = %q, want 3 passwords and 1 key attempt", got)
	}
}
