package alert_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"warden/internal/hub/alert"
)

type memory struct {
	mu      sync.Mutex
	rows    map[string]alert.PendingAlert
	fail    bool
	changed chan struct{}
}

func newMemory() *memory {
	return &memory{rows: map[string]alert.PendingAlert{}, changed: make(chan struct{}, 100)}
}

func (m *memory) SaveAlert(_ context.Context, p alert.PendingAlert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("disk")
	}
	m.rows[p.Message.ID] = p
	m.changed <- struct{}{}
	return nil
}

func (m *memory) DeleteAlert(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, id)
	m.changed <- struct{}{}
	return nil
}

func (m *memory) PendingAlerts(context.Context) ([]alert.PendingAlert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Collect(maps.Values(m.rows)), nil
}

func (m *memory) wait(t *testing.T, ok func(map[string]alert.PendingAlert) bool) {
	t.Helper()
	for {
		m.mu.Lock()
		done := ok(m.rows)
		m.mu.Unlock()
		if done {
			return
		}
		select {
		case <-m.changed:
		case <-time.After(3 * time.Second):
			t.Fatal("store did not reach the expected state")
		}
	}
}

func TestCriticalSurvivesRestart(t *testing.T) {
	db := newMemory()
	// Never run: the alert is only queued when the process ends.
	before, err := alert.New(alert.Options{HubOrigin: "https://h.example", Store: db})
	if err != nil {
		t.Fatal(err)
	}
	before.Notify(alert.Alert{Severity: alert.Critical, Key: "k", Title: "trap"})
	before.Notify(alert.Alert{Severity: alert.Warning, Title: "disk"})
	if len(db.rows) != 1 {
		t.Fatalf("stored %d", len(db.rows))
	}

	a, b := newFake("a", 0), newFake("b", -1)
	routes := []alert.Route{{a, alert.Info}, {b, alert.Info}}
	d, _ := start(t, alert.Options{Store: db, Routes: routes})
	if m := recv(t, a); m.Title != "trap" {
		t.Fatal(m.Title)
	}
	db.wait(t, func(r map[string]alert.PendingAlert) bool {
		for _, p := range r {
			return slices.Equal(p.Delivered, []string{"a"})
		}
		return false
	})
	// A repeat of a restored alert is merged.
	d.Notify(alert.Alert{Severity: alert.Critical, Key: "k", Title: "trap"})

	// The next process sends only to the channel still missing.
	a2, b2 := newFake("a", 0), newFake("b", 0)
	start(t, alert.Options{Store: db, Routes: []alert.Route{{a2, alert.Info}, {b2, alert.Info}}})
	recv(t, b2)
	db.wait(t, func(r map[string]alert.PendingAlert) bool { return len(r) == 0 })
	if a2.count() != 0 {
		t.Error("sent again to a channel that had accepted it")
	}
}

func TestStoredAlertRetriedAndGivenUp(t *testing.T) {
	db := newMemory()
	a := newFake("a", 3) // the whole first round fails
	d, c := start(t, alert.Options{Store: db, Routes: []alert.Route{{a, alert.Info}}})
	d.Notify(alert.Alert{Severity: alert.Critical, Title: "x"})
	advance := func() {
		c.add(6 * time.Minute)
		c.tick <- c.Now()
		c.tick <- c.Now()
	}
	for range 3 {
		<-a.tried
	}
	for len(a.got) == 0 {
		advance()
	}
	db.wait(t, func(r map[string]alert.PendingAlert) bool { return len(r) == 0 })

	a.mu.Lock()
	a.fail = -1
	a.mu.Unlock()
	d.Notify(alert.Alert{Severity: alert.Critical, Title: "y"})
	c.add(25 * time.Hour)
	for empty := false; !empty; {
		advance()
		db.mu.Lock()
		empty = len(db.rows) == 0
		db.mu.Unlock()
	}
}

func TestStoreFailureStillDelivers(t *testing.T) {
	db := newMemory()
	db.fail = true
	a := newFake("a", 0)
	d, _ := start(t, alert.Options{Store: db, Routes: []alert.Route{{a, alert.Info}}})
	if err := d.Notify(alert.Alert{Severity: alert.Critical, Title: "x"}); err != nil {
		t.Fatal(err)
	}
	recv(t, a)
}
