package runtime

import (
	"context"
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/agent/remediate"
)

type fakeRemediator struct {
	release chan error
	calls   chan string
}

func (f fakeRemediator) PackagesBusy(context.Context) (bool, error) { return false, nil }
func (f fakeRemediator) UpdatePackages(ctx context.Context, p []string) (remediate.PackageReport, error) {
	select {
	case err := <-f.release:
		return remediate.PackageReport{Packages: p, Note: "done"}, err
	case <-ctx.Done():
		return remediate.PackageReport{}, ctx.Err()
	}
}
func (f fakeRemediator) RemoveSSHKey(_ context.Context, user, fp string) (remediate.KeyReport, error) {
	f.calls <- "key " + user + " " + fp
	return remediate.KeyReport{User: user}, nil
}
func (f fakeRemediator) RemoveJob(_ context.Context, p, sum string) (remediate.JobReport, error) {
	f.calls <- "job " + p + " " + sum
	return remediate.JobReport{}, remediate.ErrRefused
}

func updatePackages(c *wardenv1.Command) {
	c.Body = &wardenv1.Command_UpdatePackages{UpdatePackages: &wardenv1.UpdatePackages{Packages: []string{"openssl"}}}
}

func removeKey(c *wardenv1.Command) {
	c.Body = &wardenv1.Command_RemoveSshKey{RemoveSshKey: &wardenv1.RemoveSshKey{User: "ann", Fingerprint: "f"}}
}

func removeJob(c *wardenv1.Command) {
	c.Body = &wardenv1.Command_RemoveJob{RemoveJob: &wardenv1.RemoveJob{Path: "/etc/cron.d/x", Sha256: "s"}}
}

func TestRepairs(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	f := fakeRemediator{release: make(chan error), calls: make(chan string, 8)}
	h.start(h.config(), Deps{Remediator: f})
	push := func(body func(*wardenv1.Command)) string {
		id, signed := h.command(h.keys.approve, body)
		h.hub.push(signed)
		return id
	}

	update := push(updatePackages)
	// Other commands do not wait for the installation, and a second one is
	// turned away.
	id := push(removeKey)
	if r := h.hub.result(id, 1); r.Status != succeeded || <-f.calls != "key ann f" {
		t.Fatalf("key: %v %q", r.Status, r.Error)
	}
	if r := h.hub.result(push(updatePackages), 1); r.Error != remediate.ErrBusy.Error() {
		t.Fatalf("second update: %v %q", r.Status, r.Error)
	}
	f.release <- nil
	if r := h.hub.result(update, 1); r.Status != succeeded || !strings.Contains(string(r.Output), "openssl") {
		t.Fatalf("update: %v %q %q", r.Status, r.Error, r.Output)
	}
	if r := h.hub.result(push(removeJob), 1); r.Status == succeeded || <-f.calls != "job /etc/cron.d/x s" {
		t.Fatalf("job: %v %q", r.Status, r.Error)
	}

	// The hub's own key may not sign any of them.
	for _, body := range []func(*wardenv1.Command){updatePackages, removeKey, removeJob} {
		id, signed := h.command(h.keys.auto, body)
		h.hub.push(signed)
		if r := h.hub.result(id, 1); r.Status == succeeded {
			t.Fatal("an automatic key was accepted")
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("something ran")
	}
}

func TestRepairsAreRefusedInSafeMode(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	f := fakeRemediator{release: make(chan error), calls: make(chan string, 8)}
	cfg := h.config()
	cfg.SafeMode = true
	h.start(cfg, Deps{Remediator: f})
	for _, body := range []func(*wardenv1.Command){updatePackages, removeKey, removeJob} {
		id, signed := h.command(h.keys.approve, body)
		h.hub.push(signed)
		if r := h.hub.result(id, 1); r.Error != "the agent is in safe mode" {
			t.Fatalf("%v %q", r.Status, r.Error)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("something ran")
	}
}

func TestNoPackagesWhileAFirewallChangeWaits(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	f := fakeRemediator{release: make(chan error), calls: make(chan string, 8)}
	h.start(h.config(), Deps{Remediator: f, Firewall: &fakeFirewall{status: firewall.Status{Pending: true}}})
	id, signed := h.command(h.keys.approve, updatePackages)
	h.hub.push(signed)
	if r := h.hub.result(id, 1); r.Error != "a firewall change awaits confirmation" {
		t.Fatalf("%v %q", r.Status, r.Error)
	}
}
