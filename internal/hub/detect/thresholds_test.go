package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

func TestParseOverridesRefusals(t *testing.T) {
	for name, text := range map[string]string{
		"not a list":    `{}`,
		"unknown field": `[{"scope":"server","id":"a","cpu_percent":60}]`,
		"bad scope":     `[{"scope":"fleet","id":"a"}]`,
		"bad ID":        `[{"scope":"server","id":"a b"}]`,
		"too low":       `[{"scope":"server","id":"a","disk_percent":49}]`,
		"too high":      `[{"scope":"group","id":"a","memory_percent":100}]`,
		"fraction":      `[{"scope":"group","id":"a","inode_percent":80.5}]`,
		"repeated":      `[{"scope":"group","id":"a"},{"scope":"group","id":"a"}]`,
		"trailing":      `[] []`,
		"too many":      "[" + strings.TrimSuffix(strings.Repeat(`{"scope":"group","id":"a"},`, 201), ",") + "]",
		"too long":      "[" + strings.Repeat(" ", MaxOverridesBytes) + "]",
	} {
		if _, err := ParseOverrides(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseOverrides(f *testing.F) {
	f.Add(`[{"scope":"server","id":"a","disk_percent":60}]`)
	f.Add(`null`)
	f.Fuzz(func(t *testing.T, text string) {
		list, err := ParseOverrides(text)
		if err == nil && len(list) > MaxOverrides {
			t.Fatal("unbounded")
		}
	})
}

func TestResolveThresholds(t *testing.T) {
	list, err := ParseOverrides(`[{"scope":"server","id":"s1","disk_percent":95},
		{"scope":"group","id":"g1","disk_percent":70,"memory_percent":80},
		{"scope":"group","id":"g2","memory_percent":60},
		{"scope":"group","id":"other","inode_percent":50}]`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		base   Thresholds
		server string
		groups []string
		want   Thresholds
	}{
		{Thresholds{}, "s2", nil, Thresholds{85, 90, 85}},
		{Thresholds{Disk: 75, Memory: 10}, "s2", nil, Thresholds{75, 90, 85}},
		{Thresholds{}, "s1", []string{"g1", "g2"}, Thresholds{95, 60, 85}},
		{Thresholds{}, "s2", []string{"g1", "g2"}, Thresholds{70, 60, 85}},
	} {
		if got := Resolve(c.base, list, c.server, c.groups); got != c.want {
			t.Errorf("%s %v: %+v, want %+v", c.server, c.groups, got, c.want)
		}
	}
}

func TestMonitorUsesTheServersThresholds(t *testing.T) {
	now := start
	m := NewMonitor(clock(&now))
	limits := Thresholds{Disk: 60, Inode: 70}
	var got []string
	for _, v := range []struct{ disk, inodes float64 }{
		{61, 71}, {59, 69}, // inside the margin: both stay firing
		{57, 67}, {61, 0},
	} {
		now = now.Add(15 * time.Second)
		for _, a := range m.Observe("s1", Sample{At: now, Limits: limits,
			Disks: []Disk{{Mount: "/", UsedPercent: v.disk, InodesPercent: v.inodes}}}) {
			got = append(got, fmt.Sprintf("%s %v", a.Kind, a.Firing))
		}
	}
	want := []string{"inodes_high true", "disk_high true", "inodes_high false", "disk_high false", "disk_high true"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestOnlyOfflineIsACriticalMetricAlert(t *testing.T) {
	for kind, want := range map[string]wardenv1.Severity{AlertOffline: critical, AlertDisk: high, AlertDiskFull: high,
		AlertMemory: high, AlertInodes: high, AlertUnusual: low} {
		if got := alert("s", kind, "", true, start, 0, "x").Severity; got != want {
			t.Errorf("%s: %v", kind, got)
		}
	}
}

func TestIncidentsOfferRemovalOnlyWithWhatTheAgentNeeds(t *testing.T) {
	fingerprint, hash := "SHA256:"+strings.Repeat("a", 43), strings.Repeat("b", 64)
	for _, c := range []struct {
		name   string
		rule   Rule
		event  *wardenv1.Event
		action string
		offer  bool
	}{
		{"key", ruleAuthorizedKey(), ev(core.EventAuthorizedKeyAdded, "f", core.AttrUser, "root",
			core.AttrFingerprint, fingerprint), "ssh_key.remove", true},
		{"key without fingerprint", ruleAuthorizedKey(), ev(core.EventAuthorizedKeyAdded, "f", core.AttrUser, "root"),
			"ssh_key.remove", false},
		{"job", ruleJobChanged(), ev(core.EventJobAdded, "j", core.AttrPath, "/etc/cron.d/x", core.AttrSHA256, hash),
			"job.remove", true},
		{"job without hash", ruleJobChanged(), ev(core.EventJobAdded, "j", core.AttrPath, "/etc/cron.d/x"), "job.remove", false},
	} {
		f, ok := c.rule.Match(&Input{ServerID: "s1", Event: c.event, Context: StaticContext{}})
		if !ok {
			t.Fatalf("%s: no finding", c.name)
		}
		if got := slices.ContainsFunc(f.Actions, func(a Action) bool { return a.Action == c.action }); got != c.offer {
			t.Errorf("%s: offered %v", c.name, got)
		}
	}
}
