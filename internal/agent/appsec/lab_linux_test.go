//go:build lab

package appsec_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/appsec"
)

// sender is a documentation address, which no allowlist covers.
const sender = "203.0.113.9"

// TestLabCrowdSec switches AppSec on the machine's own CrowdSec through every
// mode and sends one request a virtual patching rule matches. It changes that
// CrowdSec, so it runs only when WARDEN_LAB_APPSEC_KEY_FILE names a bouncer key,
// on a disposable machine.
func TestLabCrowdSec(t *testing.T) {
	keyFile := os.Getenv("WARDEN_LAB_APPSEC_KEY_FILE")
	if keyFile == "" {
		t.Skip("WARDEN_LAB_APPSEC_KEY_FILE is not set")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cscli := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/usr/bin/cscli", args...).Output()
		if err != nil {
			t.Fatalf("cscli %v: %v", args, err)
		}
		return string(out)
	}
	banned := func() bool { return strings.Contains(cscli("decisions", "list", "--ip", sender, "-o", "raw"), sender) }
	cscli("decisions", "delete", "--ip", sender)
	cscli("alerts", "delete", "--all")

	address := ""
	m := appsec.New(appsec.Options{})
	set := func(mode wardenv1.AppSecMode) {
		t.Helper()
		start := time.Now()
		note, err := m.Set(ctx, mode)
		if err != nil {
			t.Fatalf("set %v: %v", mode, err)
		}
		t.Logf("set %v took %v: %.60s", mode, time.Since(start).Round(100*time.Millisecond), note)
		if rest, ok := strings.CutPrefix(note, "AppSec listens on "); ok {
			address, _, _ = strings.Cut(rest, ". ")
		}
	}
	ask := func(uri string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/", nil)
		if err != nil {
			return 0, err
		}
		for name, value := range map[string]string{"Ip": sender, "Uri": uri, "Host": "app.example.com",
			"Verb": "GET", "Api-Key": strings.TrimSpace(string(key)), "User-Agent": "curl/8.0"} {
			req.Header.Set("X-Crowdsec-Appsec-"+name, value)
		}
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return 0, err
		}
		return res.StatusCode, res.Body.Close()
	}
	expect := func(uri string, status int) {
		t.Helper()
		got, err := ask(uri)
		if err != nil || got != status {
			t.Errorf("GET %s: status %d, error %v; want %d", uri, got, err, status)
			return
		}
		t.Logf("GET %s: %d", uri, got)
	}

	set(wardenv1.AppSecMode_APP_SEC_MODE_OFF)
	set(wardenv1.AppSecMode_APP_SEC_MODE_LOG)
	t.Logf("listening on %s", address)
	expect("/.env", http.StatusOK)
	expect("/", http.StatusOK)
	// Two different rules from one address are what CrowdSec's scenario bans
	// for. Only logging must not lead there.
	expect("/.git/config", http.StatusOK)
	time.Sleep(15 * time.Second) // nothing to wait on: no ban is expected
	if banned() {
		t.Error("only logging led to a ban")
	}
	if out := cscli("alerts", "list", "--kind", "waf", "-o", "raw"); !strings.Contains(out, "vpatch-env-access") {
		t.Errorf("the match was not recorded: %q", out)
	}
	// Another file CrowdSec cannot load: its own test must refuse the reload,
	// the files must be restored and it must keep running.
	broken := "/etc/crowdsec/acquis.d/zz-warden-lab-broken.yaml"
	if err := os.WriteFile(broken, []byte("source: no-such-source\nlabels:\n  type: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = m.Set(ctx, wardenv1.AppSecMode_APP_SEC_MODE_BLOCK)
	if rmErr := os.Remove(broken); rmErr != nil {
		t.Fatal(rmErr)
	}
	t.Logf("with a broken file: %v", err)
	if err == nil {
		t.Error("a configuration CrowdSec rejects was accepted")
	}
	expect("/.env", http.StatusOK)

	set(wardenv1.AppSecMode_APP_SEC_MODE_BLOCK)
	expect("/.env", http.StatusForbidden)
	expect("/", http.StatusOK)
	// Blocking does let CrowdSec ban a sender that matches two rules.
	expect("/.git/config", http.StatusForbidden)
	for deadline := time.Now().Add(30 * time.Second); !banned(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Error("two matches in block mode led to no ban")
			break
		}
	}
	cscli("decisions", "delete", "--ip", sender)
	set(wardenv1.AppSecMode_APP_SEC_MODE_OFF)
	if c, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		c.Close()
		t.Errorf("%s still listens after off", address)
	}
}
