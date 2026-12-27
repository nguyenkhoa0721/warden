//go:build lab

package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"warden/internal/signer/authtest"
)

const (
	prefix = "wle2e-"
	base   = "/run/wle2e"
	rpID   = "hub.warden.test"
	origin = "https://hub.warden.test"

	hubIP, webIP, appIP, dbIP = "203.0.113.10", "203.0.113.21", "203.0.113.22", "203.0.113.23"
	relayIP, natgwIP          = "203.0.113.24", "203.0.113.30"
	attackerIP, adminIP       = "203.0.113.66", "203.0.113.5"
	appPrivate, dbPrivate     = "10.20.0.22", "10.20.0.23"
	natIP                     = "192.168.50.2"
	poolPort                  = "3333"
)

var agents = []string{"web", "app", "db", "relay", "nat"}

// sh runs a command where the tests are and returns its output.
func sh(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return string(out), err
}

// inNode builds a command that runs inside a node.
func inNode(name string, args ...string) *exec.Cmd {
	pid, _ := sh("sh", base+"/node.sh", "pid", name)
	return exec.Command("nsenter", append([]string{"-t", strings.TrimSpace(pid), "-a"}, args...)...)
}

// run runs a shell line inside a node.
func run(name, line string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c := inNode(name, "sh", "-c", line)
	cmd := exec.CommandContext(ctx, c.Path, c.Args[1:]...)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func must(t *testing.T, name, line string) string {
	t.Helper()
	out, err := run(name, line)
	if err != nil {
		t.Fatalf("%s: %s: %v\n%s", name, line, err, out)
	}
	return out
}

// role builds a command running a helper of roles_test.go: in a node, or in a
// bare namespace such as the attacker's.
func role(where, what string, args ...string) *exec.Cmd {
	if where == "attacker" || where == "admin" || where == "natgw" {
		self, _ := os.Executable()
		c := exec.Command("ip", append([]string{"netns", "exec", prefix + where, self}, args...)...)
		c.Env = append(os.Environ(), "WLE2E_ROLE="+what)
		return c
	}
	return inNode(where, append([]string{"env", "WLE2E_ROLE=" + what, "/opt/wle2e/stub"}, args...)...)
}

// reaches says whether a new connection from a place gets an answer.
func reaches(from, addr string) bool {
	out, _ := role(from, "dial", addr).CombinedOutput()
	return strings.TrimSpace(string(out)) == "ok"
}

// connects says whether a TCP connection is established, whatever is said on it.
func connects(from, addr string) bool {
	out, _ := role(from, "connect", addr).CombinedOutput()
	return strings.TrimSpace(string(out)) == "ok"
}

// serve starts listeners in a node that live until the node stops.
func serve(t *testing.T, node, unit string, addrs ...string) {
	t.Helper()
	if _, err := run(node, "systemctl is-active --quiet "+unit); err == nil {
		return
	}
	must(t, node, "systemd-run --quiet --unit="+unit+" --setenv=WLE2E_ROLE=listen /opt/wle2e/stub "+strings.Join(addrs, " "))
	for _, a := range addrs {
		port := a[strings.LastIndex(a, ":")+1:]
		waitFor(t, 10*time.Second, node+" listens on "+port, func() bool {
			out, _ := run(node, "ss -ltnH 'sport = :"+port+"'")
			return strings.TrimSpace(out) != ""
		})
	}
}

// waitFor polls until ok, and fails the test after limit. It returns how long
// it took.
func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > limit {
			t.Fatalf("after %v still not: %s", limit, what)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return time.Since(start)
}

// client is a browser of the hub: its TLS, its cookie and the headers the API
// asks of a page.
type client struct {
	http   *http.Client
	origin string
}

func newClient() *client { return newClientFor(origin, hubIP) }

// newClientFor is a browser at one hub's address.
func newClientFor(origin, ip string) *client {
	pool := x509.NewCertPool()
	ca, err := os.ReadFile(base + "/webca/ca.pem")
	if err != nil {
		panic(err)
	}
	pool.AppendCertsFromPEM(ca)
	jar, _ := cookiejar.New(nil)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &client{origin: origin, http: &http.Client{Jar: jar, Timeout: 90 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
	}}}
}

// apiError is a refusal of the hub.
type apiError struct {
	Status        int
	Code, Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

// call does one request below /api/v1. out may be nil.
func (c *client) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	} else if method != "GET" {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequest(method, c.origin+"/api/v1"+path, body)
	if err != nil {
		return err
	}
	if method != "GET" {
		req.Header.Set("X-Warden", "1")
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string }
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Code == "" {
			e.Error.Message = string(raw)
		}
		return &apiError{res.StatusCode, e.Error.Code, e.Error.Message}
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// fleet is the environment the scenarios share: a hub with an owner and one
// enrolled agent per server node.
type fleet struct {
	node string // where the setup code was printed, "hub" when empty
	*client
	key *authtest.Authenticator
	ids map[string]string // node name to server ID
}

var (
	shared   *fleet
	setupErr string
)

func challengeOf(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	var o struct{ Challenge string }
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatalf("options %s: %v", raw, err)
	}
	b, err := base64.RawURLEncoding.DecodeString(o.Challenge)
	if err != nil || len(b) == 0 {
		t.Fatalf("challenge in %s: %v", raw, err)
	}
	return b
}

func (f *fleet) get(t *testing.T, path string, out any) {
	t.Helper()
	if err := f.call("GET", path, nil, out); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

func (f *fleet) post(t *testing.T, path string, in, out any) {
	t.Helper()
	if err := f.call("POST", path, in, out); err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
}

type prepared struct {
	ID      string    `json:"id"`
	Summary string    `json:"summary"`
	Expires time.Time `json:"expires_at"`
	Changes []struct {
		ServerName string   `json:"server_name"`
		Added      []string `json:"added"`
		Removed    []string `json:"removed"`
	} `json:"changes"`
	Warnings []struct{ Level, Text string } `json:"warnings"`
	Options  json.RawMessage                `json:"assertion_options"`
}

type completed struct {
	OperationID string `json:"operation_id"`
	TerminalID  string `json:"terminal_id"`
}

// prepare asks what an action would do.
func (f *fleet) prepare(t *testing.T, action string, params any) (prepared, error) {
	t.Helper()
	var p prepared
	err := f.call("POST", "/approvals", map[string]any{"action": action, "params": params, "reason": "end to end test"}, &p)
	return p, err
}

// complete approves with the passkey.
func (f *fleet) complete(t *testing.T, p prepared) (completed, error) {
	t.Helper()
	var c completed
	err := f.call("POST", "/approvals/"+p.ID+"/complete",
		map[string]any{"assertion": json.RawMessage(f.key.Assert(challengeOf(t, p.Options)))}, &c)
	return c, err
}

func (f *fleet) approve(t *testing.T, action string, params any) (prepared, completed) {
	t.Helper()
	p, err := f.prepare(t, action, params)
	if err != nil {
		t.Fatalf("prepare %s: %v", action, err)
	}
	c, err := f.complete(t, p)
	if err != nil {
		t.Fatalf("complete %s: %v", action, err)
	}
	return p, c
}

type operation struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Servers []struct {
		ServerID string `json:"server_id"`
		Status   string `json:"status"`
		Error    string `json:"error"`
	} `json:"servers"`
	ConfirmBy *time.Time `json:"confirm_by"`
}

// settle waits until an operation leaves "running".
func (f *fleet) settle(t *testing.T, id string, limit time.Duration) operation {
	t.Helper()
	var o operation
	waitFor(t, limit, "operation "+id+" settles", func() bool {
		f.get(t, "/operations/"+id, &o)
		return o.Status != "running"
	})
	return o
}

type server struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Status         string     `json:"status"`
	PublicIPs      []string   `json:"public_ips"`
	PrivateIPs     []string   `json:"private_ips"`
	UnconfirmedIPs []string   `json:"unconfirmed_ips"`
	MeshIP         string     `json:"mesh_ip"`
	OS             string     `json:"os"`
	AgentVersion   string     `json:"agent_version"`
	LastSeenAt     *time.Time `json:"last_seen_at"`
	CPU            float64    `json:"cpu_percent"`
	Memory         float64    `json:"memory_percent"`
	Disk           float64    `json:"disk_percent"`
	FirewallMode   string     `json:"firewall_mode"`
	SafeMode       bool       `json:"safe_mode"`
	NotFollowing   bool       `json:"not_following"`
	ReenrollNeeded bool       `json:"reenroll_needed"`
	Host           map[string]any
	Modules        []struct{ Name, Status, Error string }
	ListeningPorts []map[string]any `json:"listening_ports"`
}

func (f *fleet) server(t *testing.T, name string) server {
	t.Helper()
	var s server
	f.get(t, "/servers/"+f.ids[name], &s)
	return s
}

// need gives a scenario the environment, building it once: the first owner, a
// login and every agent installed with the command the UI shows.
func need(t *testing.T) *fleet {
	t.Helper()
	if shared != nil {
		return shared
	}
	if setupErr != "" {
		t.Fatal("setup failed earlier: " + setupErr)
	}
	setupErr = "see the first failure"
	f := &fleet{client: newClient(), key: authtest.New(rpID, origin), ids: map[string]string{}}
	f.setupOwner(t)
	for _, name := range agents {
		f.install(t, name)
	}
	waitFor(t, time.Minute, "every server online", func() bool {
		for _, name := range agents {
			if f.server(t, name).Status != "online" {
				return false
			}
		}
		return true
	})
	f.checkTerm(t)
	shared = f
	return f
}

// termBug says what a server enrolled a moment ago knows of the leadership term
// when it differs from the hub's: every command is then refused.
var termBug string

// checkTerm records that fault for the first scenario to report.
func (f *fleet) checkTerm(t *testing.T) {
	t.Helper()
	var session struct{ Hub struct{ Term uint64 } }
	f.get(t, "/session", &session)
	for _, name := range agents {
		var state struct{ Term uint64 }
		out, _ := run(name, "cat /var/lib/warden/command-state.json 2>/dev/null")
		_ = json.Unmarshal([]byte(out), &state)
		if state.Term != session.Hub.Term {
			termBug = fmt.Sprintf("the hub's term is %d, the freshly enrolled agent on %s knows %d: it refuses every command as stale", session.Hub.Term, name, state.Term)
		}
	}
}

func (f *fleet) setupOwner(t *testing.T) {
	node := cmp.Or(f.node, "hub")
	t.Helper()
	var needed struct{ Needed bool }
	waitFor(t, 30*time.Second, "the hub answers", func() bool { return f.call("GET", "/setup", nil, &needed) == nil })
	if !needed.Needed {
		t.Fatal("the hub already has an owner")
	}
	out := must(t, node, "cat /root/setup-code")
	code := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "    ") {
			code = strings.TrimSpace(line)
		}
	}
	var begin struct {
		Options json.RawMessage `json:"creation_options"`
	}
	f.post(t, "/setup/begin", map[string]string{"token": code, "name": "Lab Owner"}, &begin)
	var done struct {
		Codes []string `json:"recovery_codes"`
	}
	var creation struct{ User struct{ ID string } }
	_ = json.Unmarshal(begin.Options, &creation)
	f.key.UserHandle, _ = base64.RawURLEncoding.DecodeString(creation.User.ID)
	f.post(t, "/setup/finish", map[string]any{"credential": json.RawMessage(f.key.Register(challengeOf(t, begin.Options)))}, &done)
	t.Logf("first owner registered with the setup code; %d recovery codes", len(done.Codes))
	f.post(t, "/logout", nil, nil)
	f.login(t)
}

func (f *fleet) login(t *testing.T) {
	t.Helper()
	var begin struct {
		Options json.RawMessage `json:"assertion_options"`
	}
	f.post(t, "/login/begin", nil, &begin)
	f.post(t, "/login/finish", map[string]any{"assertion": json.RawMessage(f.key.Assert(challengeOf(t, begin.Options)))}, nil)
	var session struct {
		User struct{ Name, Role string }
	}
	f.get(t, "/session", &session)
	t.Logf("logged in with the passkey as %s (%s)", session.User.Name, session.User.Role)
}

// install adds a server in the UI and runs the command it shows on the node.
func (f *fleet) install(t *testing.T, name string) {
	t.Helper()
	var added struct {
		ServerID string `json:"server_id"`
		Command  string `json:"install_command"`
	}
	f.post(t, "/servers", map[string]any{"name": name, "group_ids": []string{}}, &added)
	f.ids[name] = added.ServerID
	start := time.Now()
	out, err := run(name, added.Command)
	if err != nil {
		t.Fatalf("install on %s: %v\n%s", name, err, out)
	}
	t.Logf("installed %s with the command of the UI in %v:\n%s", name, time.Since(start).Round(time.Millisecond), out)
}
