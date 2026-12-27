package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"warden/internal/signer/authtest"
)

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// certificate writes a self-signed certificate for localhost.
func certificate(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, block := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile: {Type: "EC PRIVATE KEY", Bytes: private}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(parsed)
	return certFile, keyFile, pool
}

// process is a program under test.
type process struct {
	cmd     *exec.Cmd
	logs    bytes.Buffer
	done    chan error
	stopped bool
}

func start(t *testing.T, cmd *exec.Cmd) *process {
	t.Helper()
	p := &process{cmd: cmd, done: make(chan error, 1)}
	cmd.Stdout, cmd.Stderr = &p.logs, &p.logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.done <- cmd.Wait() }()
	t.Cleanup(func() {
		p.stop()
		if t.Failed() {
			t.Logf("%s:\n%s", cmd.Path, p.logs.String())
		}
	})
	return p
}

// stop asks the program to end and returns how it did.
func (p *process) stop() error {
	if p.stopped {
		return nil
	}
	p.stopped = true
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-p.done:
		return err
	case <-time.After(30 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
		return os.ErrDeadlineExceeded
	}
}

// TestTheBinary starts the real programs on loopback, signs in and stops them.
func TestTheBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the programs")
	}
	// Short, for the signer's Unix socket.
	dir, err := os.MkdirTemp("", "wb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for _, name := range []string{"warden-hub", "warden-signer"} {
		out, err := exec.Command("go", "build", "-o", filepath.Join(dir, name), "warden/cmd/"+name).CombinedOutput()
		if err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
	}
	creds := filepath.Join(dir, "creds")
	for _, d := range []string{creds, filepath.Join(dir, "signer")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	master := make([]byte, 32)
	rand.Read(master)
	if err := os.WriteFile(filepath.Join(creds, "master-key"), master, 0o400); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, pool := certificate(t, dir)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	web, agents, enrollment := freeAddress(t), freeAddress(t), freeAddress(t)
	_, port, _ := net.SplitHostPort(web)
	origin := "https://localhost:" + port
	env := []string{"CREDENTIALS_DIRECTORY=" + creds, "WARDEN_PUBLIC_URL=" + origin, "WARDEN_RP_ID=localhost",
		"WARDEN_HTTP_LISTEN=" + web, "WARDEN_AGENT_LISTEN=" + agents, "WARDEN_ENROLL_LISTEN=" + enrollment,
		"WARDEN_STATE_DIR=" + filepath.Join(dir, "hub"), "WARDEN_SIGNER_SOCKET=" + filepath.Join(dir, "s.sock"),
		"WARDEN_TLS_CERT=" + certFile, "WARDEN_TLS_KEY=" + keyFile, "WARDEN_HUB_ADDRESSES=127.0.0.1",
		"WARDEN_AGENT_URL=https://" + agents, "WARDEN_RELEASE_DIR=" + filepath.Join(dir, "release"),
		"WARDEN_CLOUDFLARE_RANGES=false"}
	signerCommand := func(args ...string) *exec.Cmd {
		c := exec.Command(filepath.Join(dir, "warden-signer"), args...)
		c.Env = []string{"CREDENTIALS_DIRECTORY=" + creds}
		return c
	}
	hubCommand := func(args ...string) *exec.Cmd {
		c := exec.Command(filepath.Join(dir, "warden-hub"), args...)
		c.Env = env
		return c
	}

	setupOut, err := signerCommand("init", "--state", filepath.Join(dir, "signer")).Output()
	if err != nil {
		t.Fatalf("signer init: %v", err)
	}
	code := regexp.MustCompile(`[A-Z2-7]{5}(-[A-Z2-7]{1,5}){5}`).FindString(string(setupOut))
	if code == "" {
		t.Fatalf("no setup code in %q", setupOut)
	}
	start(t, signerCommand("serve", "--state", filepath.Join(dir, "signer"), "--socket", filepath.Join(dir, "s.sock"),
		"--rp-id", "localhost", "--origin", origin, "--allow-user", me.Uid))
	hub := start(t, hubCommand("run"))

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	defer client.CloseIdleConnections()
	fetch := func(path string) (*http.Response, string) {
		t.Helper()
		res, err := client.Get(origin + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(body)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		res, err := client.Get(origin + "/healthz")
		if err == nil {
			res.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	if res, body := fetch("/healthz"); res.StatusCode != 200 || !strings.Contains(body, `"standby":false`) {
		t.Fatalf("healthz: %d %s", res.StatusCode, body)
	}
	res, page := fetch("/")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src") {
		t.Fatalf("UI: %d %v", res.StatusCode, res.Header)
	}
	if asset := regexp.MustCompile(`/assets/[\w.-]+\.js`).FindString(page); asset != "" {
		if res, _ := fetch(asset); res.StatusCode != 200 {
			t.Fatalf("%s: %d", asset, res.StatusCode)
		}
	} else {
		t.Log("the UI was not built into this binary")
	}

	post := func(path string, in any) map[string]any {
		t.Helper()
		body, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", origin+"/api/v1"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Warden", "1")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		if res.StatusCode != http.StatusNoContent {
			if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
				t.Fatal(err)
			}
		}
		if res.StatusCode >= 300 {
			t.Fatalf("%s: %d %v", path, res.StatusCode, out)
		}
		return out
	}
	unb64 := func(v any) []byte {
		s, _ := v.(string)
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := authtest.New("localhost", origin)
	options := post("/setup/begin", map[string]string{"token": code, "name": "An"})["creation_options"].(map[string]any)
	key.UserHandle = unb64(options["user"].(map[string]any)["id"])
	post("/setup/finish", map[string]any{"credential": json.RawMessage(key.Register(unb64(options["challenge"])))})
	post("/logout", map[string]any{})
	if res, _ := fetch("/api/v1/session"); res.StatusCode != 401 {
		t.Fatalf("session after logout: %d", res.StatusCode)
	}
	options = post("/login/begin", map[string]any{})["assertion_options"].(map[string]any)
	post("/login/finish", map[string]any{"assertion": json.RawMessage(key.Assert(unb64(options["challenge"])))})
	if res, body := fetch("/api/v1/session"); res.StatusCode != 200 || !strings.Contains(body, `"role":"owner"`) {
		t.Fatalf("session: %d %s", res.StatusCode, body)
	}

	if out, err := hubCommand("backup", "-out", filepath.Join(dir, "copy")).CombinedOutput(); err != nil {
		t.Fatalf("backup: %v %s", err, out)
	}
	if info, err := os.Stat(filepath.Join(dir, "copy", "core.db")); err != nil || info.Size() == 0 {
		t.Fatalf("no backup: %v", err)
	}
	for _, path := range []string{"hub/hub.key", "hub/ca.pem"} {
		if info, err := os.Stat(filepath.Join(dir, path)); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v", path, err)
		}
	}
	if out, err := hubCommand("init").CombinedOutput(); err != nil || !strings.Contains(string(out), "CA fingerprint") {
		t.Fatalf("init: %v %s", err, out)
	}

	client.CloseIdleConnections()
	if err := hub.stop(); err != nil {
		t.Fatalf("the hub did not stop cleanly: %v", err)
	}
	if strings.Contains(hub.logs.String(), code) {
		t.Fatal("the setup code reached the hub's log")
	}
}
