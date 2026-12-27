// Package gatewaytest runs a gateway over loopback TLS and speaks to it as an
// agent does, verifying commands with the real command.Verifier.
package gatewaytest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/command"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/pki"
)

// HubID names the hub under test.
const HubID = "hub-a"

const wait = 10 * time.Second

// Hub is a gateway with its store and listeners.
type Hub struct {
	Store   *store.Store
	Gateway *gateway.Gateway
	CA      *pki.CA

	config gateway.Config
	agents *httptest.Server
	enroll *httptest.Server

	mu            sync.Mutex
	notifications []gateway.Notification
}

// Options changes how a Hub starts.
type Options struct {
	// Approval is the signer's key, trusted for approved commands.
	ApprovalKeyID string
	ApprovalKey   ed25519.PublicKey
	Standby       bool
	Leader        gateway.Leader
	BehindProxy   bool
	ReplayGrace   time.Duration
	NoHubCIDRs    bool // the hub does not know its own address
	Peer          *wardenv1.TrustedHub
	// MaxEventsPerDay is gateway.Config's.
	MaxEventsPerDay int
}

// Notify implements gateway.Notifier.
func (h *Hub) Notify(_ context.Context, n gateway.Notification) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.notifications = append(h.notifications, n)
}

// Notifications returns what was sent out.
func (h *Hub) Notifications(kind string) []gateway.Notification {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []gateway.Notification
	for _, n := range h.notifications {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

// Start runs a hub until the test ends.
func Start(t testing.TB, o Options) *Hub {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	cipher, err := store.NewCipher("k1", key)
	must(t, err)
	st, err := store.Open(ctx, store.Options{Dir: filepath.Join(dir, "data"), Cipher: cipher})
	must(t, err)
	t.Cleanup(func() { st.Close() })
	ca, err := pki.LoadOrCreate(filepath.Join(dir, "ca"), "test CA", time.Now)
	must(t, err)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	hubKey, err := command.NewSigner("hub-key", private)
	must(t, err)
	trust := &wardenv1.TrustBundle{Keys: []*wardenv1.TrustedKey{
		{KeyId: "hub-key", Ed25519PublicKey: public, MaxClass: wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC}}}
	if o.ApprovalKeyID != "" {
		trust.Keys = append(trust.Keys, &wardenv1.TrustedKey{KeyId: o.ApprovalKeyID, Ed25519PublicKey: o.ApprovalKey,
			MaxClass: wardenv1.CommandClass_COMMAND_CLASS_APPROVED})
	}
	h := &Hub{Store: st, CA: ca, config: gateway.Config{
		Store: st, CA: ca, HubID: HubID, HubKey: hubKey, Trust: trust, Standby: o.Standby, Leader: o.Leader,
		BehindProxy: o.BehindProxy, MaxEventsPerDay: o.MaxEventsPerDay, ReplayGrace: o.ReplayGrace, Peer: o.Peer,
		Endpoints: []*wardenv1.HubEndpoint{{Url: "https://localhost:8443", Addresses: []string{"198.51.100.1"}}},
		HubCIDRs:  []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")},
	}}
	if o.NoHubCIDRs {
		h.config.HubCIDRs = nil
	}
	h.Restart(t)
	return h
}

// Restart replaces the gateway and its listeners over the same store, as
// restarting the hub does. Connected agents must Disconnect first.
func (h *Hub) Restart(t testing.TB) {
	t.Helper()
	config := h.config
	config.Notifier = h
	var err error
	h.Gateway, err = gateway.New(context.Background(), config)
	must(t, err)
	cert, err := h.CA.IssueServer([]string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	must(t, err)
	tlsConfig, err := pki.AgentPortConfig(cert, []*x509.Certificate{h.CA.Certificate()}, h.Gateway.Revocations(), time.Now)
	must(t, err)
	h.agents = serve(t, pretend(h.Gateway.AgentHandler()), tlsConfig)
	h.enroll = serve(t, h.Gateway.EnrollHandler(), pki.EnrollmentPortConfig(cert))
}

const remoteHeader = "Test-Remote"

// pretend lets an agent choose the address it appears to connect from, which
// loopback listeners cannot otherwise show.
func pretend(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get(remoteHeader); a != "" {
			r.RemoteAddr = net.JoinHostPort(a, "40000")
		}
		next.ServeHTTP(w, r)
	})
}

func serve(t testing.TB, handler http.Handler, config *tls.Config) *httptest.Server {
	s := httptest.NewUnstartedServer(handler)
	s.TLS = config
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	return s
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type memory struct {
	mu    sync.Mutex
	state command.State
}

func (m *memory) Load() (command.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, nil
}

func (m *memory) Save(s command.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = s
	return nil
}

// Agent is an enrolled server.
type Agent struct {
	ID      string
	Address string // its public address
	// Remote is the address the hub sees the agent connect from, the public
	// address by default. Empty leaves the loopback the test really uses, which
	// proves nothing about the server.
	Remote string
	// Term, when set, is the leadership term the agent claims in its Hello.
	Term     uint64
	Verifier *command.Verifier
	Trust    *wardenv1.TrustBundle

	t      testing.TB
	hub    *Hub
	client *http.Client
	info   *wardenv1.HostInfo

	stream   *connect.BidiStreamForClient[wardenv1.AgentMessage, wardenv1.HubMessage]
	cancel   context.CancelFunc
	incoming chan *wardenv1.HubMessage
	done     chan struct{}
}

// Enroll creates a server and enrolls an agent for it. n picks its addresses.
func (h *Hub) Enroll(t testing.TB, name string, n int) *Agent {
	t.Helper()
	ctx := context.Background()
	server, err := h.Store.CreateServer(ctx, name, nil)
	must(t, err)
	token := "token-" + server.ID
	_, err = h.Store.CreateEnrollmentToken(ctx, server.ID, token)
	must(t, err)
	a := h.NewAgent(t, name, n)
	response, err := a.EnrollWith(token)
	must(t, err)
	a.adopt(t, response)
	return a
}

// NewAgent prepares an agent that has not enrolled.
func (h *Hub) NewAgent(t testing.TB, name string, n int) *Agent {
	address := netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}).String()
	return &Agent{t: t, hub: h, Address: address, Remote: address, info: &wardenv1.HostInfo{
		Hostname: name, OsId: "ubuntu", OsVersion: "24.04", Arch: "amd64",
		Interfaces: []*wardenv1.NetworkInterface{{Name: "eth0", Cidrs: []string{address + "/24"},
			Kind: wardenv1.NetworkInterface_KIND_PUBLIC}},
		WireguardPublicKey: publicWireGuard(n),
	}}
}

func publicWireGuard(n int) string {
	b := make([]byte, 32)
	b[0] = byte(n)
	return base64.StdEncoding.EncodeToString(b)
}

var key *ecdsa.PrivateKey
var keyOnce sync.Once

func agentKey() *ecdsa.PrivateKey {
	keyOnce.Do(func() { key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	return key
}

// Join enrolls a prepared agent with a token.
func (a *Agent) Join(token string) {
	a.t.Helper()
	response, err := a.EnrollWith(token)
	must(a.t, err)
	a.adopt(a.t, response)
}

// EnrollWith asks to enroll with a token.
func (a *Agent) EnrollWith(token string) (*wardenv1.EnrollResponse, error) {
	private := agentKey()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, private)
	if err != nil {
		return nil, err
	}
	config, err := pki.EnrollmentClientConfig(pki.Fingerprint(a.hub.CA.Certificate()), "localhost", time.Now)
	if err != nil {
		return nil, err
	}
	client := wardenv1connect.NewEnrollmentServiceClient(
		&http.Client{Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true, DisableKeepAlives: true}},
		a.hub.enroll.URL)
	response, err := client.Enroll(context.Background(),
		connect.NewRequest(&wardenv1.EnrollRequest{Token: token, CsrDer: csr, Host: a.info}))
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func (a *Agent) adopt(t testing.TB, r *wardenv1.EnrollResponse) {
	t.Helper()
	a.ID, a.Trust = r.GetServerId(), r.GetTrust()
	var err error
	a.Verifier, err = command.NewVerifier(a.ID, r.GetTrust(), &memory{state: command.State{Term: r.GetTerm()}}, time.Now)
	must(t, err)
	config, err := pki.AgentClientConfig(
		tls.Certificate{Certificate: [][]byte{r.GetCertificateDer()}, PrivateKey: agentKey()},
		[]*x509.Certificate{a.hub.CA.Certificate()}, "localhost", time.Now)
	must(t, err)
	a.client = &http.Client{Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}}
	t.Cleanup(a.Disconnect)
}

// Connect opens the stream, says hello and waits for the welcome.
func (a *Agent) Connect() *wardenv1.Welcome {
	a.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	client := wardenv1connect.NewAgentServiceClient(a.client, a.hub.agents.URL)
	a.stream = client.Connect(ctx)
	if a.Remote != "" {
		a.stream.RequestHeader().Set(remoteHeader, a.Remote)
	}
	a.incoming, a.done = make(chan *wardenv1.HubMessage, 1000), make(chan struct{})
	stream, incoming, done := a.stream, a.incoming, a.done
	a.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Hello{Hello: &wardenv1.Hello{
		AgentVersion: "1.0.0", Host: a.info, Term: max(a.Term, a.Verifier.Term())}}})
	go func() {
		defer close(done)
		defer close(incoming)
		for {
			m, err := stream.Receive()
			if err != nil {
				return
			}
			select {
			case incoming <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	return a.next("welcome", func(m *wardenv1.HubMessage) bool { return m.GetWelcome() != nil }).GetWelcome()
}

// Disconnect drops the stream.
func (a *Agent) Disconnect() {
	if a.cancel == nil {
		return
	}
	a.stream.CloseRequest()
	a.cancel()
	select {
	case <-a.done:
	case <-time.After(wait):
		a.t.Error("the stream did not end")
	}
	a.cancel = nil
}

// Closed waits for the hub to end the stream.
func (a *Agent) Closed() {
	a.t.Helper()
	timeout := time.After(wait)
	for {
		select {
		case _, ok := <-a.incoming:
			if !ok {
				return
			}
		case <-timeout:
			a.t.Fatal("the stream stayed open")
		}
	}
}

// Send sends one message.
func (a *Agent) Send(m *wardenv1.AgentMessage) {
	a.t.Helper()
	must(a.t, a.stream.Send(m))
}

func (a *Agent) next(what string, match func(*wardenv1.HubMessage) bool) *wardenv1.HubMessage {
	a.t.Helper()
	timeout := time.After(wait)
	for {
		select {
		case m, ok := <-a.incoming:
			if !ok {
				a.t.Fatalf("stream closed while waiting for %s", what)
			}
			if match(m) {
				return m
			}
		case <-timeout:
			a.t.Fatalf("no %s", what)
		}
	}
}

// Signed returns the next command as sent.
func (a *Agent) Signed() *wardenv1.SignedCommand {
	a.t.Helper()
	return a.next("command", func(m *wardenv1.HubMessage) bool { return m.GetCommand() != nil }).GetCommand()
}

// Command returns the next command, which the verifier must accept.
func (a *Agent) Command() *wardenv1.Command {
	a.t.Helper()
	c, err := a.Verifier.Verify(a.Signed())
	if err != nil {
		a.t.Fatalf("the agent refused a command: %v", err)
	}
	return c
}

// Arrived returns the commands already received, without waiting. Other
// messages among them are dropped.
func (a *Agent) Arrived() []*wardenv1.Command {
	a.t.Helper()
	var out []*wardenv1.Command
	for {
		select {
		case m, ok := <-a.incoming:
			if !ok {
				return out
			}
			if m.GetCommand() != nil {
				c, err := a.Verifier.Verify(m.GetCommand())
				if err != nil {
					a.t.Fatalf("the agent refused a command: %v", err)
				}
				out = append(out, c)
			}
		default:
			return out
		}
	}
}

// Until answers commands with success until one has the kind, which it returns
// unanswered.
func (a *Agent) Until(kind string) *wardenv1.Command {
	a.t.Helper()
	for {
		c := a.Command()
		if command.Kind(c) == kind {
			return c
		}
		a.Succeed(c)
	}
}

// Result answers a command.
func (a *Agent) Result(c *wardenv1.Command, status wardenv1.CommandResult_Status, message string) {
	a.t.Helper()
	a.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_CommandResult{CommandResult: &wardenv1.CommandResult{
		CommandId: c.GetId(), Status: status, Error: message}}})
}

// Succeed answers with success.
func (a *Agent) Succeed(c *wardenv1.Command) {
	a.t.Helper()
	a.Result(c, wardenv1.CommandResult_STATUS_SUCCEEDED, "")
}

// Events sends events and waits until the hub has acknowledged them.
func (a *Agent) Events(events ...*wardenv1.Event) []string {
	a.t.Helper()
	for _, e := range events {
		if e.At == nil {
			e.At = timestamppb.Now()
		}
	}
	a.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Events{Events: &wardenv1.EventBatch{Events: events}}})
	return a.next("acknowledgement", func(m *wardenv1.HubMessage) bool { return m.GetEventAck() != nil }).GetEventAck().GetEventIds()
}

// Sync waits until the hub has handled everything sent before. Commands read
// on the way are dropped.
func (a *Agent) Sync() {
	a.t.Helper()
	a.Events(&wardenv1.Event{Id: store.NewID(), Kind: "change.note", Severity: wardenv1.Severity_SEVERITY_INFO})
}

// Eventually waits until ok, which another goroutine makes true.
func Eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		<-time.After(2 * time.Millisecond)
	}
}

// Refused connects and returns why the hub ended the stream.
func (a *Agent) Refused() error {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	stream := wardenv1connect.NewAgentServiceClient(a.client, a.hub.agents.URL).Connect(ctx)
	defer stream.CloseResponse()
	// A refusal can make the send fail before the reason is read.
	_ = stream.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Hello{Hello: &wardenv1.Hello{Host: a.info}}})
	_ = stream.CloseRequest()
	_, err := stream.Receive()
	return err
}

// Tunnel opens a tunnel stream.
func (a *Agent) Tunnel(ctx context.Context) *connect.BidiStreamForClient[wardenv1.TunnelFrame, wardenv1.TunnelFrame] {
	return wardenv1connect.NewAgentServiceClient(a.client, a.hub.agents.URL).Tunnel(ctx)
}

// Info is what the agent says about its machine. Changes apply at the next
// Connect.
func (a *Agent) Info() *wardenv1.HostInfo { return a.info }

// Renew asks for a new certificate and uses it from the next Connect.
func (a *Agent) Renew(ctx context.Context) error {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, agentKey())
	if err != nil {
		return err
	}
	response, err := wardenv1connect.NewAgentServiceClient(a.client, a.hub.agents.URL).RenewCertificate(ctx,
		connect.NewRequest(&wardenv1.RenewCertificateRequest{CsrDer: csr}))
	if err != nil {
		return err
	}
	config, err := pki.AgentClientConfig(
		tls.Certificate{Certificate: [][]byte{response.Msg.GetCertificateDer()}, PrivateKey: agentKey()},
		[]*x509.Certificate{a.hub.CA.Certificate()}, "localhost", time.Now)
	if err != nil {
		return err
	}
	a.client = &http.Client{Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}}
	return nil
}

// Query returns the hub's next question about its primary.
func (a *Agent) Query() string {
	a.t.Helper()
	return a.next("query", func(m *wardenv1.HubMessage) bool { return m.GetPeerHubQuery() != nil }).GetPeerHubQuery().GetQueryId()
}
