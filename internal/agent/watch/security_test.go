package watch_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

// A user floods a kind; root's events of that kind still arrive, and what was
// held back is named.
func TestEmitterFloodFromUser(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	var got []*wardenv1.Event
	e := watch.NewEmitter(func(ev *wardenv1.Event) { got = append(got, ev) }, c.now, 5, 1)
	job := func(uid, path string) {
		e.Emit(watch.Info(core.EventJobAdded, path, map[string]string{watch.AttrUID: uid}))
	}
	for i := range 40 {
		job("1000", fmt.Sprintf("/home/a/u%02d.service", i))
	}
	job("0", "/etc/cron.d/evil")
	job("1001", "/home/b/x.service")
	if n := len(got); n != 7 || got[5].Subject != "/etc/cron.d/evil" {
		t.Fatalf("%d events: %v", n, got)
	}
	for i := range 20 {
		e.Emit(watch.Info(core.EventLoginSucceeded, "a", map[string]string{core.AttrUser: "a", core.AttrMethod: "publickey", "n": fmt.Sprint(i)}))
	}
	before := len(got)
	e.Emit(watch.Info(core.EventLoginSucceeded, "root", map[string]string{core.AttrUser: "root"}))
	if len(got) != before+1 {
		t.Fatal("root's login was held back by a user's")
	}
	c.t = c.t.Add(time.Hour)
	got = nil
	e.Flush()
	var summary *wardenv1.Event
	for _, ev := range got {
		if ev.Kind == core.EventJobAdded {
			summary = ev
		}
	}
	if summary == nil || summary.Attributes[watch.AttrSuppressed] != "35" || summary.Attributes[watch.AttrUID] != "1000" {
		t.Fatalf("summary %v", summary)
	}
	all := ""
	for k, v := range summary.Attributes {
		if strings.HasPrefix(k, watch.AttrSubjects) {
			all += v + " | "
		}
	}
	for i := 5; i < 40; i++ {
		if !strings.Contains(all, fmt.Sprintf("u%02d.service", i)) {
			t.Fatalf("subject %d vanished: %v", i, summary.Attributes)
		}
	}
}

func TestEmitterBounds(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	n := 0
	var last *wardenv1.Event
	e := watch.NewEmitter(func(ev *wardenv1.Event) { n++; last = ev }, c.now, 1, 1)
	// More users than there are buckets: the rest share one.
	for i := range 2000 {
		e.Emit(watch.Info(core.EventJobAdded, strings.Repeat("s", 900)+fmt.Sprint(i), map[string]string{watch.AttrUID: fmt.Sprint(i + 1)}))
	}
	if n > 600 {
		t.Fatalf("%d events left the host", n)
	}
	e.Emit(watch.Info(core.EventJobAdded, "/etc/cron.d/x", nil))
	if last.Subject != "/etc/cron.d/x" {
		t.Fatal("root's event was held back")
	}
	c.t = c.t.Add(time.Hour)
	e.Flush()
	if last.Attributes[watch.AttrSubjectsOmitted] == "" {
		t.Errorf("omissions not counted: %v", last.Attributes)
	}
}
