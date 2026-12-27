package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/pki"
)

func (h *harness) reenroll() {
	h.t.Helper()
	if _, _, err := Enroll(context.Background(), EnrollOptions{
		Hub: h.hub.enroll, Fingerprint: pki.Fingerprint(h.ca.Certificate()), Token: "token",
		StateDir: h.dir, SSHDir: h.sshDir, Force: true,
	}); err != nil {
		h.t.Fatal(err)
	}
}

func TestEnrollmentStartsAtTheHubsTerm(t *testing.T) {
	h := newHarness(t, false)
	h.hub.response.Term = 4
	h.enroll()
	a := h.start(h.config(), Deps{Responder: &fakeResponder{}})
	id, signed := h.command(h.keys.auto, func(c *wardenv1.Command) { freeze(c); c.Term = 4 })
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != succeeded {
		t.Fatalf("a command of the hub's term: %v %q", r.Status, r.Error)
	}
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}

	// Enrolling again takes the term the hub says, even a lower one, and
	// keeps the sequence of a key that stays.
	h.hub.response.Term = 2
	h.reenroll()
	j, err := openJournal(h.dir)
	if err != nil || j.data.Term != 2 || j.data.Sequences["hub"] != 1 {
		t.Fatalf("command state %+v, %v", j, err)
	}
	// A new key under an old name starts from nothing.
	h.hub.response.Trust = newKeys(t, "").bundle
	h.reenroll()
	if j, err = openJournal(h.dir); err != nil || len(j.data.Sequences) != 0 {
		t.Fatalf("command state %+v, %v", j, err)
	}
}

func newCA(t *testing.T) *pki.CA {
	t.Helper()
	ca, err := pki.LoadOrCreate(filepath.Join(t.TempDir(), "ca.pem"), "standby", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func sshLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func addHubs(hubs ...*wardenv1.TrustedHub) func(*wardenv1.Command) {
	return func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_UpdateTrust{UpdateTrust: &wardenv1.UpdateTrust{AddHubs: hubs}}
	}
}

func TestApprovedStandbyIsTrustedWithoutARestart(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	a := h.start(h.config(), Deps{Responder: &fakeResponder{}})
	h.hub.connected()

	ca := newCA(t)
	standby := newHub(t, ca)
	standby.stop()
	// The standby knows the agent by the certificate of the first CA.
	standby.clientCA, standby.standby = h.ca, true
	standby.restart()
	line := sshLine(t)
	trust := &wardenv1.TrustBundle{Keys: h.other.bundle.Keys, SshCaAuthorizedKeys: []string{line}}
	hub := &wardenv1.TrustedHub{Url: "https://" + standby.addr, Addresses: []string{"127.0.0.1"}, CaDer: ca.Certificate().Raw, Trust: trust}

	id, signed := h.command(h.keys.auto, addHubs(hub))
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Error != "the key may not sign this command" {
		t.Fatalf("a hub added a hub: %v %q", r.Status, r.Error)
	}
	id, signed = h.command(h.keys.approve, addHubs(hub))
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != succeeded {
		t.Fatalf("add: %v %q", r.Status, r.Error)
	}
	standby.connected()
	if a.leaderURL() != "https://"+h.hub.addr {
		t.Fatalf("leader is %s", a.leaderURL())
	}
	if b, err := os.ReadFile(filepath.Join(h.sshDir, "ca.pub")); err != nil || !strings.Contains(string(b), line) {
		t.Errorf("SSH CA file %q, %v", b, err)
	}
	// It may not command until it leads.
	id, signed = h.command(h.other.approve, freeze)
	standby.push(signed)
	if r := standby.result(id, 1); r.Error != "this hub is not the leader" {
		t.Fatalf("a standby commanded: %v %q", r.Status, r.Error)
	}

	saved := mustIdentity(t, h.dir)
	hubs := saved.endpoints()
	if len(hubs) != 2 || !hubs[1].Standby || len(a.HubHosts()) != 2 || len(saved.trust.Keys) != 4 {
		t.Fatalf("stored hubs %v, keys %d", hubs, len(saved.trust.Keys))
	}
	_, _, cas := saved.credentials()
	_, standbyCAs, err := saved.hub(hub.Url)
	if err != nil || len(cas) != 1 || len(standbyCAs) != 1 || bytes.Equal(cas[0].Raw, standbyCAs[0].Raw) {
		t.Fatalf("each hub keeps its own CA: %v", err)
	}

	// The key that came with it can start the new term, on the running agent.
	id, signed = h.command(h.other.approve, func(c *wardenv1.Command) {
		c.Term = 1
		c.Body = &wardenv1.Command_AssumeLeadership{AssumeLeadership: &wardenv1.AssumeLeadership{Term: 1}}
	})
	standby.push(signed)
	if r := standby.result(id, 1); r.Status != succeeded || a.leaderURL() != hub.Url {
		t.Fatalf("takeover: %v %q, leader %s", r.Status, r.Error, a.leaderURL())
	}
}

func TestRefusedUpdateTrustChangesNothing(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	h.start(h.config(), Deps{Responder: &fakeResponder{}})
	ca := newCA(t)
	// A good hub and SSH CA, then one that reuses a known key ID with
	// another key: nothing of either may stay.
	hijack := newKeys(t, "").bundle
	id, signed := h.command(h.keys.approve, addHubs(
		&wardenv1.TrustedHub{Url: "https://a.example", Addresses: []string{"203.0.113.1"}, CaDer: ca.Certificate().Raw,
			Trust: &wardenv1.TrustBundle{Keys: h.other.bundle.Keys, SshCaAuthorizedKeys: []string{sshLine(t)}}},
		&wardenv1.TrustedHub{Url: "https://b.example", Addresses: []string{"203.0.113.2"}, CaDer: ca.Certificate().Raw, Trust: hijack},
	))
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Status != failed {
		t.Fatalf("got %v %q", r.Status, r.Error)
	}
	saved := mustIdentity(t, h.dir)
	if len(saved.endpoints()) != 1 || len(saved.trust.Keys) != 2 || len(saved.trust.SshCaAuthorizedKeys) != 0 {
		t.Fatalf("something was kept: %v, %v", saved.endpoints(), saved.trust)
	}
	id, signed = h.command(h.other.auto, freeze)
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Error != "unknown signing key" {
		t.Fatalf("got %v %q", r.Status, r.Error)
	}
}

func TestAddedHubIsValidated(t *testing.T) {
	ca := newCA(t)
	good := func(edit func(*wardenv1.TrustedHub)) *wardenv1.TrustedHub {
		h := &wardenv1.TrustedHub{Url: "https://hub.example:7443", Addresses: []string{"203.0.113.5", "2001:db8::5"}, CaDer: ca.Certificate().Raw}
		edit(h)
		return h
	}
	if _, err := parseTrustedHub(good(func(*wardenv1.TrustedHub) {}), time.Now()); err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueServer([]string{"leaf.example"}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*wardenv1.TrustedHub){
		"plain http":  func(h *wardenv1.TrustedHub) { h.Url = "http://hub.example" },
		"user":        func(h *wardenv1.TrustedHub) { h.Url = "https://u@hub.example" },
		"path":        func(h *wardenv1.TrustedHub) { h.Url = "https://hub.example/x" },
		"query":       func(h *wardenv1.TrustedHub) { h.Url = "https://hub.example?x=1" },
		"no host":     func(h *wardenv1.TrustedHub) { h.Url = "https://" },
		"no address":  func(h *wardenv1.TrustedHub) { h.Addresses = nil },
		"a name":      func(h *wardenv1.TrustedHub) { h.Addresses = []string{"hub.example"} },
		"unspecified": func(h *wardenv1.TrustedHub) { h.Addresses = []string{"0.0.0.0"} },
		"no CA":       func(h *wardenv1.TrustedHub) { h.CaDer = nil },
		"two CAs":     func(h *wardenv1.TrustedHub) { h.CaDer = append(bytes.Clone(h.CaDer), h.CaDer...) },
		"a leaf":      func(h *wardenv1.TrustedHub) { h.CaDer = leaf.Certificate[0] },
	} {
		if _, err := parseTrustedHub(good(edit), time.Now()); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}

	id := &identity{hubs: []*wardenv1.HubEndpoint{{Url: "https://first.example"}}, cas: []*x509.Certificate{ca.Certificate()},
		trust: &wardenv1.TrustBundle{}}
	var many []*wardenv1.TrustedHub
	for _, n := range []string{"a", "b", "c", "d"} {
		many = append(many, good(func(h *wardenv1.TrustedHub) { h.Url = "https://" + n }))
	}
	if _, _, err := id.mergeHubs(many, time.Now()); err == nil {
		t.Fatal("more hubs than the limit")
	}
	for name, line := range map[string]string{"options": `command="x" ` + sshLine(t), "two lines": sshLine(t) + "\n" + sshLine(t), "junk": "junk"} {
		cmd := &wardenv1.UpdateTrust{AddHubs: []*wardenv1.TrustedHub{good(func(h *wardenv1.TrustedHub) {
			h.Trust = &wardenv1.TrustBundle{SshCaAuthorizedKeys: []string{line}}
		})}}
		if _, err := id.planUpdate(cmd, time.Now()); err == nil {
			t.Errorf("accepted SSH CA: %s", name)
		}
	}
	// The same listener spelled differently is replaced, not added.
	merged, urls, err := id.mergeHubs([]*wardenv1.TrustedHub{
		good(func(h *wardenv1.TrustedHub) { h.Url = "https://FIRST.example:443/" }),
	}, time.Now())
	if err != nil || len(merged) != 1 || urls[0] != "https://first.example" {
		t.Fatalf("replace: %v %v %v", merged, urls, err)
	}
	id.added = merged
	if hubs := id.endpoints(); len(hubs) != 1 || hubs[0].Standby {
		t.Fatalf("a replaced hub changed its role: %v", hubs)
	}
}
