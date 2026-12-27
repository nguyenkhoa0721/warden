//go:build lab

package e2e

import (
	"slices"
	"strings"
	"testing"
	"time"
)

type incident struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Score    int    `json:"score"`
	ServerID string `json:"server_id"`
	Actions  []struct {
		Action, Label string
		Params        map[string]any
	} `json:"suggested_actions"`
	Timeline []struct {
		Kind, Title, Severity string
		Untrusted             map[string]string
	} `json:"timeline"`
}

func (f *fleet) incidents(t *testing.T, query string) []incident {
	t.Helper()
	var page struct{ Items []incident }
	f.get(t, "/incidents?limit=200&"+query, &page)
	return page.Items
}

func Test01SetupAndEnroll(t *testing.T) {
	f := need(t)
	if termBug != "" {
		t.Error(termBug)
	}
	for _, name := range agents {
		s := f.server(t, name)
		t.Logf("%s: %s public=%v private=%v unconfirmed=%v os=%q agent=%s modules=%d ports=%d", name, s.Status,
			s.PublicIPs, s.PrivateIPs, s.UnconfirmedIPs, s.OS, s.AgentVersion, len(s.Modules), len(s.ListeningPorts))
		if s.Status != "online" || s.OS == "" || s.AgentVersion != "0.0.1" {
			t.Errorf("%s is not fully described: %+v", name, s)
		}
	}
	want := map[string]string{"web": webIP, "app": appIP, "db": dbIP, "relay": relayIP, "nat": natgwIP}
	for name, ip := range want {
		if got := f.server(t, name).PublicIPs; !slices.Equal(got, []string{ip}) {
			t.Errorf("%s: the hub should have seen %s, has %v", name, ip, got)
		}
	}
	// A private address is only the server's word until a person confirms it.
	app := f.server(t, "app")
	if !slices.Contains(app.UnconfirmedIPs, appPrivate) || slices.Contains(app.PrivateIPs, appPrivate) {
		t.Errorf("app's private address should be unconfirmed: private=%v unconfirmed=%v", app.PrivateIPs, app.UnconfirmedIPs)
	}

	t.Run("metrics", func(t *testing.T) {
		var m struct {
			Resolution int `json:"resolution_seconds"`
			At         []time.Time
			Series     map[string][]*float64
		}
		took := waitFor(t, 90*time.Second, "two samples of db", func() bool {
			f.get(t, "/servers/"+f.ids["db"]+"/metrics?range=1h", &m)
			return len(m.At) >= 2
		})
		s := f.server(t, "db")
		var procs struct{ Items []map[string]any }
		waitFor(t, 100*time.Second, "a process list of db", func() bool {
			f.get(t, "/servers/"+f.ids["db"]+"/processes", &procs)
			s = f.server(t, "db")
			return len(procs.Items) > 0
		})
		var over struct {
			Servers   struct{ Total, Online int }
			Attention []struct{ Level, Text string }
		}
		f.get(t, "/overview", &over)
		t.Logf("%d samples after %v, resolution %ds; cpu %.1f%% memory %.1f%% disk %.1f%%; %d processes; overview %+v",
			len(m.At), took.Round(time.Second), m.Resolution, s.CPU, s.Memory, s.Disk, len(procs.Items), over)
		// No disk: a node's root is an overlay, which is not a disk of its own.
		if s.Memory <= 0 || len(procs.Items) == 0 || over.Servers.Online != len(agents) {
			t.Errorf("metrics, processes or overview are missing")
		}
		t.Logf("host of db: %v", s.Host)
		t.Logf("listening ports of db: %v", s.ListeningPorts)
		t.Logf("modules of db: %v", s.Modules)
	})

	t.Run("addresses", func(t *testing.T) {
		// web claims an address nobody has and the address of db.
		must(t, "web", "ip link add claim type dummy && ip addr add 203.0.113.99/32 dev claim && ip addr add "+dbIP+"/32 dev claim && ip link set claim up && systemctl restart warden-agent")
		defer must(t, "web", "ip link del claim; systemctl restart warden-agent")
		var s server
		waitFor(t, 90*time.Second, "web reports the new addresses", func() bool {
			s = f.server(t, "web")
			return slices.Contains(s.UnconfirmedIPs, "203.0.113.99") || slices.Contains(s.PublicIPs, "203.0.113.99")
		})
		t.Logf("web after claiming: public=%v private=%v unconfirmed=%v", s.PublicIPs, s.PrivateIPs, s.UnconfirmedIPs)
		for _, ip := range []string{"203.0.113.99", dbIP} {
			if slices.Contains(s.PublicIPs, ip) || slices.Contains(s.PrivateIPs, ip) {
				t.Errorf("web's claim to %s was believed", ip)
			}
		}
		// Even a person who confirms with the passkey cannot give web the address
		// of db.
		status, out := f.stepped(t, "PATCH", "/servers/"+f.ids["web"], map[string]any{"confirm_ips": []string{dbIP}})
		if status != 409 {
			t.Errorf("confirming db's address for web: %d %s, want a conflict", status, out)
		} else {
			t.Logf("refused: %s", out)
		}
		var found []incident
		waitFor(t, 15*time.Second, "an incident about the claim", func() bool {
			found = nil
			for _, i := range f.incidents(t, "status=open&server_id="+f.ids["web"]) {
				found = append(found, i)
			}
			return len(found) > 0
		})
		t.Logf("incident: %q %s", found[0].Title, found[0].Severity)
		if !strings.Contains(strings.Join(f.server(t, "db").PublicIPs, " "), dbIP) {
			t.Errorf("db lost its own address")
		}
	})

	f.confirmPrivate(t)
}

// confirmPrivate is the person confirming the addresses of the private network,
// which only the servers themselves have reported.
func (f *fleet) confirmPrivate(t *testing.T) {
	t.Helper()
	for name, ip := range map[string]string{"app": appPrivate, "db": dbPrivate} {
		// Confirming opens firewalls, so the hub asks for the passkey again.
		f.steppedUp(t, "PATCH", "/servers/"+f.ids[name], map[string]any{"private_network": "vpc1", "confirm_ips": []string{ip}})
		if s := f.server(t, name); !slices.Contains(s.PrivateIPs, ip) {
			t.Errorf("%s: %s is not trusted after confirming: %v %v", name, ip, s.PrivateIPs, s.UnconfirmedIPs)
		}
	}
}
