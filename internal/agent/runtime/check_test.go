package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/check"
)

type fakeChecks chan string

func (f fakeChecks) Run(ctx context.Context, name string) ([]byte, error) {
	if name == "nope" {
		return nil, &check.UnknownError{Name: name}
	}
	select {
	case out := <-f:
		return []byte(out), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func runCheck(name string) func(*wardenv1.Command) {
	return func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RunCheck{RunCheck: &wardenv1.RunCheck{Check: name}}
	}
}

func TestChecksRunBesideTheWorker(t *testing.T) {
	h := newHarness(t, false)
	h.enroll()
	checks := make(fakeChecks)
	a := h.start(h.config(), Deps{Checks: checks, Responder: &fakeResponder{}})

	first, signed := h.command(h.keys.auto, runCheck("sshd_config"))
	h.hub.push(signed)
	beats := func() (n int) {
		h.hub.mu.Lock()
		defer h.hub.mu.Unlock()
		for _, m := range h.hub.log {
			if m.GetHeartbeat() != nil {
				n++
			}
		}
		return n
	}
	before := beats()
	waitFor(t, "heartbeats during the check", func() bool { return beats() > before+2 })
	// Other commands do not wait for it, a second check is turned away, and
	// asking again neither runs nor refuses it.
	h.hub.push(signed)
	id, other := h.command(h.keys.auto, freeze)
	h.hub.push(other)
	if r := h.hub.result(id, 1); r.Status != succeeded {
		t.Fatalf("freeze: %v %q", r.Status, r.Error)
	}
	id, other = h.command(h.keys.auto, runCheck("sshd_config"))
	h.hub.push(other)
	if r := h.hub.result(id, 1); r.Error != check.ErrBusy.Error() {
		t.Fatalf("second check: %v %q", r.Status, r.Error)
	}
	checks <- `{"ok":true}`
	if r := h.hub.result(first, 1); r.Status != succeeded || string(r.Output) != `{"ok":true}` {
		t.Fatalf("check: %v %q %q", r.Status, r.Error, r.Output)
	}

	waitFor(t, "the runner to be free", func() bool { return a.checkRunning("") })
	id, other = h.command(h.keys.auto, runCheck("nope"))
	h.hub.push(other)
	if r := h.hub.result(id, 1); r.Error != "unknown check" {
		t.Fatalf("unknown: %v %q", r.Status, r.Error)
	}

	// One cut off by a stop is reported after the restart, and not run again.
	waitFor(t, "the runner to be free", func() bool { return a.checkRunning("") })
	cut, signed := h.command(h.keys.auto, runCheck("file_integrity"))
	h.hub.push(signed)
	waitFor(t, "the check to start", func() bool { return a.checkRunning(cut) })
	after, other := h.command(h.keys.auto, freeze)
	h.hub.push(other)
	h.hub.result(after, 1)
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	h.start(h.config(), Deps{Checks: checks})
	if r := h.hub.result(cut, 1); r.Status != failed || r.Error != "interrupted by an agent restart" {
		t.Fatalf("cut: %v %q", r.Status, r.Error)
	}
}

func TestHostKeys(t *testing.T) {
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ssh_host_ed25519_key.pub", line+" root@host\n")
	write("ssh_host_ed25519_key", "private")
	write("ssh_host_bad_key.pub", "-----BEGIN OPENSSH PRIVATE KEY-----")
	write("other.pub", line)
	if err := os.Symlink(filepath.Join(dir, "other.pub"), filepath.Join(dir, "ssh_host_link_key.pub")); err != nil {
		t.Fatal(err)
	}
	if got := hostKeys(dir); len(got) != 1 || got[0] != line {
		t.Fatalf("host keys: %q", got)
	}
}
