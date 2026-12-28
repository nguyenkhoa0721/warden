package app

import (
	"testing"
	"time"

	"warden/internal/hub/store"
)

func TestProbeVerdict(t *testing.T) {
	// Newest first; u is up, d is down.
	for history, want := range map[string]probeState{
		"": probeQuiet, "d": probeQuiet, "dd": probeQuiet, "ddd": probeDown, "dddu": probeDown, "dddd": probeQuiet,
		"ddud": probeQuiet, "uddd": probeRecovered, "uddu": probeQuiet, "uuddd": probeQuiet, "u": probeQuiet,
	} {
		var list []store.ProbeResult
		for i, c := range history {
			list = append(list, store.ProbeResult{Up: c == 'u', At: time.Unix(int64(100-i), 0)})
		}
		if got, _ := probeVerdict(list[:min(len(list), probeFailures+1)]); got != want {
			t.Errorf("%q: %v, want %v", history, got, want)
		}
	}
}

func TestProbeLabelLeavesSecretsOut(t *testing.T) {
	for _, c := range []struct{ kind, address, want string }{
		{"http", "https://user:pw@example.com:8443/hook/token?key=1", "shop (https://example.com:8443)"},
		{"tcp", "db.example.com:5432", "shop (db.example.com:5432)"},
		{"tls", "user:pw@example.com:443", "shop"},
		{"http", "::", "shop"},
	} {
		if got := probeLabel(store.Probe{Name: "shop", Kind: c.kind, Address: c.address}); got != c.want {
			t.Errorf("%s: %q", c.address, got)
		}
	}
}
