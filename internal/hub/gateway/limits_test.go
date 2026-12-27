package gateway_test

import (
	"strconv"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/store"
)

func TestOneServerCannotFillTheDisk(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{MaxEventsPerDay: 20})
	agent := h.Enroll(t, "a", 1)
	agent.Connect()
	n := 0
	send := func(count int, severity wardenv1.Severity) {
		var events []*wardenv1.Event
		for range count {
			n++
			events = append(events, &wardenv1.Event{Id: "e" + strconv.Itoa(n), Kind: core.EventLoginFailed, Severity: severity})
		}
		if ids := agent.Events(events...); len(ids) != count {
			t.Fatalf("%d of %d acknowledged: the rest would come back for ever", len(ids), count)
		}
	}
	stored := func() (all, limit int) {
		page, err := h.Store.Events(ctx, store.EventFilter{ServerID: agent.ID}, store.PageRequest{Limit: 200})
		must(t, err)
		for _, e := range page.Items {
			if e.Kind == "events.limit_reached" {
				limit++
			}
		}
		return len(page.Items), limit
	}
	send(50, wardenv1.Severity_SEVERITY_INFO)
	send(50, wardenv1.Severity_SEVERITY_INFO)
	if all, limit := stored(); all != 21 || limit != 1 {
		t.Fatalf("%d stored, %d notices", all, limit)
	}
	// A little room is left for what is severe.
	send(10, wardenv1.Severity_SEVERITY_CRITICAL)
	if all, limit := stored(); all != 23 || limit != 1 {
		t.Fatalf("%d stored, %d notices", all, limit)
	}
	if len(h.Notifications("events_limit")) != 1 {
		t.Fatal("not told once")
	}
}
