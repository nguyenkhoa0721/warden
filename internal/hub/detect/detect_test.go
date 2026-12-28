package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

var start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func clock(t *time.Time) func() time.Time { return func() time.Time { return *t } }

func TestRuleExamples(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules() {
		if r.ID == "" || seen[r.ID] || r.Severity == wardenv1.Severity_SEVERITY_UNSPECIFIED {
			t.Fatalf("rule %q: bad id or severity", r.ID)
		}
		seen[r.ID] = true
		if len(r.Must) == 0 || len(r.MustNot) == 0 {
			t.Errorf("%s: needs examples both ways", r.ID)
		}
		run := func(x Example) bool {
			now := start
			e := NewEngine(clock(&now))
			for _, p := range x.Prior {
				e.Process("s1", p, x.Context)
			}
			return slices.ContainsFunc(e.Process("s1", x.Event, x.Context), func(f Finding) bool { return f.RuleID == r.ID })
		}
		for _, x := range r.Must {
			if !run(x) {
				t.Errorf("%s: must match %q", r.ID, x.Name)
			}
		}
		for _, x := range r.MustNot {
			if run(x) {
				t.Errorf("%s: must not match %q", r.ID, x.Name)
			}
		}
	}
}

func at(e *wardenv1.Event, t time.Time) *wardenv1.Event {
	e.At = timestamppb.New(t)
	return e
}

func TestFailuresExpire(t *testing.T) {
	now := start
	e := NewEngine(clock(&now))
	for range 5 {
		e.Process("s1", at(ev(core.EventLoginFailed, "", core.AttrSourceIP, "192.0.2.1"), now), StaticContext{})
	}
	now = now.Add(Window + time.Second)
	got := e.Process("s1", at(ev(core.EventLoginSucceeded, "", core.AttrSourceIP, "192.0.2.1"), now), StaticContext{})
	if len(got) != 0 {
		t.Errorf("stale failures counted: %+v", got)
	}
}

func TestStateIsBounded(t *testing.T) {
	now := start
	e := NewEngine(clock(&now))
	for i := range maxTrackedSources + 500 {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)
		e.Process("s1", ev(core.EventLoginFailed, "", core.AttrSourceIP, ip), StaticContext{})
		e.Process("s1", ev(core.EventMinerIndicator, "", core.AttrIndicator, IndicatorHighCPU, core.AttrPID, fmt.Sprint(i)), StaticContext{})
	}
	if e.state.failures.len() != maxTrackedSources || e.state.miners.len() != maxTrackedWorkloads {
		t.Errorf("state = %d, %d", e.state.failures.len(), e.state.miners.len())
	}
}

func TestMinerScoring(t *testing.T) {
	tests := []struct {
		indicators    string
		score         int
		alert, freeze bool
	}{
		{IndicatorKnownHash, 100, true, true},
		{IndicatorPool, 60, true, false},
		{IndicatorArguments, 60, true, false},
		{IndicatorTempExe, 40, false, false},
		{IndicatorHighCPU, 30, false, false},
		{IndicatorFakeKernel, 40, false, false},
		{IndicatorSpawnedByWeb, 20, false, false},
		{IndicatorHighCPU + "," + IndicatorSpawnedByWeb, 50, true, false},
		{IndicatorPool + "," + IndicatorTempExe, 100, true, true},
		{IndicatorPool + "," + IndicatorHighCPU, 90, true, false},
		{IndicatorPool + "," + IndicatorPool, 60, true, false},
	}
	for _, tt := range tests {
		now := start
		got := NewEngine(clock(&now)).Process("s1", ev(core.EventMinerIndicator, "", core.AttrIndicator, tt.indicators), StaticContext{})
		if !tt.alert {
			if len(got) != 0 {
				t.Errorf("%s: alerted", tt.indicators)
			}
			continue
		}
		if len(got) != 1 || got[0].Score != tt.score || got[0].Freeze != tt.freeze {
			t.Errorf("%s: %+v", tt.indicators, got)
		}
	}
}

func TestMaintenanceLowersOnlyExpectedRules(t *testing.T) {
	now := start
	e := NewEngine(clock(&now))
	ctx := StaticContext{InMaintenance: true}
	f := e.Process("s1", ev(core.EventJobAdded, "x"), ctx)
	if len(f) != 1 || f[0].Severity != low {
		t.Errorf("job = %+v", f)
	}
	f = e.Process("s1", ev(core.EventTrapTouched, ""), ctx)
	if len(f) != 1 || f[0].Severity != critical {
		t.Errorf("trap = %+v", f)
	}
}

func TestHostileTitles(t *testing.T) {
	now := start
	e := NewEngine(clock(&now))
	evil := "x\n\x1b[31m\u202e<script>\xff" + strings.Repeat("A", 5000)
	titles := 0
	for _, r := range Rules() {
		for _, x := range r.Must {
			evilEvent := ev(x.Event.Kind, evil)
			for k := range x.Event.Attributes {
				evilEvent.Attributes[k] = x.Event.Attributes[k]
			}
			for _, k := range []string{core.AttrUser, core.AttrExecutable, core.AttrParent, core.AttrTrapKind, core.AttrPort, core.AttrCertKeyID} {
				if _, ok := evilEvent.Attributes[k]; ok {
					evilEvent.Attributes[k] = evil
				}
			}
			for _, f := range e.Process("s1", evilEvent, x.Context) {
				titles++
				if len(f.Title) > 1500 || strings.ContainsFunc(f.Title, func(r rune) bool { return !unicode.IsGraphic(r) }) {
					t.Errorf("%s: unsafe title %q", f.RuleID, f.Title)
				}
			}
		}
	}
	if titles < 20 {
		t.Fatalf("only %d titles were checked", titles)
	}
}

func FuzzProcess(f *testing.F) {
	f.Add("login.succeeded", "s", "127.0.0.1", "/etc/passwd")
	f.Add("process.miner_indicator", "x", "known_hash", "/tmp/a")
	f.Fuzz(func(t *testing.T, kind, subject, a, b string) {
		now := start
		e := NewEngine(clock(&now))
		c := NewCorrelator()
		event := ev(kind, subject, core.AttrSourceIP, a, core.AttrIndicator, a, core.AttrPath, b, core.AttrExecutable, b, core.AttrUser, subject, core.AttrCertKeyID, b)
		for _, finding := range e.Process("s1", event, StaticContext{UnknownIP: true, UnusualHour: true}) {
			c.Add(finding)
			if strings.ContainsRune(finding.Title, '\n') {
				t.Fatalf("title %q", finding.Title)
			}
		}
	})
}

func TestCorrelator(t *testing.T) {
	now := start.Add(2 * time.Hour)
	e := NewEngine(clock(&now))
	c := NewCorrelator()
	var last Incident
	opened := 0
	feed := func(server string, event *wardenv1.Event, when time.Time, ctx StaticContext) {
		for _, f := range e.Process(server, at(event, when), ctx) {
			if inc, ok := c.Add(f); ok {
				if inc.ID != last.ID {
					opened++
				}
				last = inc
			}
		}
	}
	login := ev(core.EventLoginSucceeded, "", core.AttrUser, "deploy", core.AttrSourceIP, "192.0.2.1")
	feed("s1", login, start, StaticContext{UnusualHour: true})
	if opened != 0 {
		t.Fatal("an unusual hour alone opened an incident")
	}
	feed("s1", login, start.Add(time.Minute), StaticContext{UnknownIP: true})
	if last.Score != 50 || last.Severity != "high" {
		t.Fatalf("incident = %+v", last)
	}
	feed("s1", ev(core.EventJobAdded, "cron:x"), start.Add(10*time.Minute), StaticContext{})
	feed("s1", ev(core.EventMinerIndicator, "", core.AttrIndicator, "known_hash", core.AttrPID, "9", core.AttrStartTicks, "5"), start.Add(20*time.Minute), StaticContext{})
	for i := range 3 {
		feed("s1", ev(core.EventPackagesUpdated, fmt.Sprint(i)), start.Add(25*time.Minute), StaticContext{})
	}
	if opened != 1 || last.Severity != "critical" || !last.Freeze || len(last.Timeline) != 5 || last.Score != 200 {
		t.Fatalf("opened %d, incident %+v", opened, last)
	}
	if last.Timeline[4].Count != 3 || last.Timeline[4].Severity != low {
		t.Errorf("packages = %+v", last.Timeline[4])
	}
	var actions []string
	for _, a := range last.SuggestedActions {
		actions = append(actions, a.Action)
	}
	if !slices.Equal(actions, []string{"server.isolate", "process.kill"}) {
		t.Errorf("actions = %v", actions)
	}
	feed("s1", ev(core.EventJobAdded, "cron:y"), start.Add(90*time.Minute), StaticContext{})
	if opened != 2 || len(last.Timeline) != 1 {
		t.Errorf("after the window: %d %+v", opened, last)
	}
	c.Close("s1", last.ID)
	feed("s1", ev(core.EventJobAdded, "cron:z"), start.Add(91*time.Minute), StaticContext{})
	feed("s2", ev(core.EventJobAdded, "cron:z"), start.Add(91*time.Minute), StaticContext{})
	if opened != 4 {
		t.Errorf("opened = %d", opened)
	}
}

func TestMonitorThresholds(t *testing.T) {
	now := start
	m := NewMonitor(clock(&now))
	var got []string
	step := func(mem, disk float64) {
		now = now.Add(15 * time.Second)
		for _, a := range m.Observe("s1", Sample{At: now, MemoryPercent: mem, Disks: []Disk{{Mount: "/", UsedPercent: disk}}}) {
			got = append(got, fmt.Sprintf("%s %v %d", a.Kind, a.Firing, int(now.Sub(start).Minutes())))
		}
	}
	for range 39 { // just under 10 minutes
		step(95, 50)
	}
	step(50, 86)
	step(95, 84) // between the thresholds: stays firing
	step(95, 86)
	step(95, 82)
	if want := []string{"disk_high true 10", "disk_high false 10"}; !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	got = nil
	for range 45 {
		step(95, 50)
	}
	for range 10 { // a short dip does not clear it
		step(80, 50)
	}
	step(95, 50)
	if len(got) != 1 || !strings.HasPrefix(got[0], "memory_high true") {
		t.Fatalf("got %q", got)
	}
	for range 25 {
		step(80, 50)
	}
	if len(got) != 2 || !strings.HasPrefix(got[1], "memory_high false") {
		t.Errorf("got %q", got)
	}
}

func TestMonitorDiskPredictionAndOffline(t *testing.T) {
	now := start
	m := NewMonitor(clock(&now))
	var got []Alert
	for i := range 90 {
		now = now.Add(time.Minute)
		got = append(got, m.Observe("s1", Sample{At: now, Disks: []Disk{{Mount: "/", UsedPercent: 40 + float64(i)*0.1}}})...)
	}
	if len(got) != 1 || got[0].Kind != AlertDiskFull || !got[0].Firing {
		t.Fatalf("got %+v", got)
	}
	m.Heartbeat("s1")
	now = now.Add(59 * time.Second)
	if a := m.CheckOffline(); len(a) != 0 {
		t.Errorf("too early: %+v", a)
	}
	now = now.Add(2 * time.Second)
	if a := m.CheckOffline(); len(a) != 1 || !a[0].Firing || len(m.CheckOffline()) != 0 {
		t.Errorf("offline = %+v", a)
	}
	if a := m.Heartbeat("s1"); len(a) != 1 || a[0].Firing {
		t.Errorf("back = %+v", a)
	}
}

func TestMonitorBaseline(t *testing.T) {
	for _, days := range []int{6, 8} {
		now := start.Add(30 * 24 * time.Hour)
		m := NewMonitor(clock(&now))
		today := start.Add(20 * 24 * time.Hour)
		for d := days; d > 0; d-- {
			for i := range 60 {
				m.Seed("s1", "cpu", today.AddDate(0, 0, -d).Add(time.Duration(i)*time.Minute), 10)
			}
		}
		var fired []time.Duration
		for i := range 40 {
			x := today.Add(time.Duration(i) * time.Minute)
			cpu := 70.0
			if i >= 20 {
				cpu = 12
			}
			for _, a := range m.Observe("s1", Sample{At: x, CPUPercent: cpu}) {
				if a.Kind == AlertUnusual {
					fired = append(fired, x.Sub(today))
				}
			}
		}
		var want []time.Duration
		if days >= 7 {
			want = []time.Duration{11 * time.Minute, 25 * time.Minute}
		}
		if !slices.Equal(fired, want) {
			t.Errorf("%d days: %v, want %v", days, fired, want)
		}
	}
}

func TestImportantChanges(t *testing.T) {
	c := func(id string, ago time.Duration, server, app string) Change {
		return Change{ID: id, At: start.Add(-ago), ServerID: server, App: app}
	}
	got := ImportantChanges(Reference{At: start, ServerID: "s1", App: "shop", Connected: []string{"db"}}, []Change{
		c("other", time.Minute, "s9", ""), c("db", 2*time.Minute, "db", ""), c("same-far", 50*time.Minute, "s1", ""),
		c("same-near", 3*time.Minute, "s1", ""), c("app", 55*time.Minute, "s2", "shop"),
		c("old", 61*time.Minute, "s1", "shop"), c("after", -time.Minute, "s1", "shop"),
	})
	var ids []string
	for _, r := range got {
		ids = append(ids, r.ID)
	}
	if want := []string{"app", "same-near", "same-far", "db", "other"}; !slices.Equal(ids, want) {
		t.Errorf("got %v", ids)
	}
}

func TestReadiness(t *testing.T) {
	healthy := Snapshot{
		Groups: []AppGroup{{ID: "w", Name: "web", HasLoadBalancer: true, Servers: []Node{{"a", "x", true}, {"b", "y", true}}}},
		Databases: []Database{{ID: "d", Name: "pg", PrimaryServerID: "a", Replicas: []Replica{{ServerID: "b"}},
			LastBackupAt: start.Add(-time.Hour), LastRestoreAt: start.Add(-time.Hour), BackupCopies: 3, BackupLocations: 2, OffProviderCopy: true}},
		Coolify:      &Coolify{Alive: true, LastBackupAt: start},
		Certificates: []Certificate{{"a.example", start.Add(60 * 24 * time.Hour)}},
	}
	for _, i := range Readiness(healthy, start) {
		if i.Level != "ok" {
			t.Errorf("healthy: %+v", i)
		}
	}
	bad := Snapshot{
		Groups:       []AppGroup{{ID: "w", Name: "web", Servers: []Node{{"a", "x", true}}}},
		Databases:    []Database{{ID: "d", Name: "pg", PrimaryServerID: "a", Replicas: []Replica{{ServerID: "a", Lag: time.Hour}}, LastBackupAt: start.Add(-27 * time.Hour)}},
		Coolify:      &Coolify{},
		Certificates: []Certificate{{"a.example", start.Add(13 * 24 * time.Hour)}},
	}
	var ids []string
	for _, i := range Readiness(bad, start) {
		ids = append(ids, i.ID)
		if i.Title == "" || i.Fix == "" || i.Level == "ok" {
			t.Errorf("bad item %+v", i)
		}
	}
	want := []string{"coolify:down", "database:d:backup", "certificate:a.example:expiring", "coolify:backup",
		"database:d:copies", "database:d:lag:a", "database:d:replica", "database:d:restore", "group:w:single"}
	if !slices.Equal(ids, want) {
		t.Errorf("got %q", ids)
	}
}

func BenchmarkProcess10000(b *testing.B) {
	events := make([]*wardenv1.Event, 10000)
	for i := range events {
		ip := fmt.Sprintf("10.0.%d.%d", i/200%250, i%200)
		switch i % 5 {
		case 0, 1:
			events[i] = ev(core.EventLoginFailed, "", core.AttrSourceIP, ip, core.AttrUser, "root")
		case 2:
			events[i] = ev(core.EventLoginSucceeded, "", core.AttrSourceIP, ip, core.AttrUser, "deploy")
		case 3:
			events[i] = ev(core.EventFileChanged, "", core.AttrPath, "/etc/cron.d/x")
		default:
			events[i] = ev(core.EventMinerIndicator, "", core.AttrPID, fmt.Sprint(i%100), core.AttrIndicator, IndicatorPool)
		}
		events[i].Id = fmt.Sprint(i)
	}
	now := start
	b.ReportAllocs()
	for b.Loop() {
		e, c := NewEngine(clock(&now)), NewCorrelator()
		for i, event := range events {
			for _, f := range e.Process(fmt.Sprint("s", i%50), event, StaticContext{}) {
				c.Add(f)
			}
		}
	}
}

func TestMonitorNoticesAServerThatDiedWhileTheHubWasAway(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m := NewMonitor(func() time.Time { return now })
	m.Expect("dead")
	m.Expect("back")
	now = now.Add(50 * time.Second)
	if got := m.CheckOffline(); len(got) != 0 {
		t.Fatalf("too early: %v", got)
	}
	m.Heartbeat("back")
	now = now.Add(20 * time.Second)
	if got := m.CheckOffline(); len(got) != 1 || got[0].ServerID != "dead" || !got[0].Firing {
		t.Fatalf("got %v", got)
	}
}
