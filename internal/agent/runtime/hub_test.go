package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/agent/spool"
	"warden/internal/command"
	"warden/internal/pki"
)

const testServer = "srv_test"

type noRevocations struct{}

func (noRevocations) IsRevoked(context.Context, string, *big.Int) (bool, error) { return false, nil }

type keys struct {
	auto, approve *command.Signer
	bundle        *wardenv1.TrustBundle
}

func newKeys(t *testing.T, suffix string) keys {
	t.Helper()
	k := keys{bundle: &wardenv1.TrustBundle{}}
	add := func(id string, class wardenv1.CommandClass) *command.Signer {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := command.NewSigner(id, priv)
		if err != nil {
			t.Fatal(err)
		}
		k.bundle.Keys = append(k.bundle.Keys, &wardenv1.TrustedKey{KeyId: id, Ed25519PublicKey: pub, MaxClass: class})
		return s
	}
	k.auto = add("hub"+suffix, wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC)
	k.approve = add("approver"+suffix, wardenv1.CommandClass_COMMAND_CLASS_APPROVED)
	return k
}

// stream is one agent connection as the hub sees it.
type stream struct {
	mu sync.Mutex
	s  *connect.BidiStream[wardenv1.AgentMessage, wardenv1.HubMessage]
}

func (s *stream) send(m *wardenv1.HubMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.Send(m)
}

type fakeHub struct {
	wardenv1connect.UnimplementedAgentServiceHandler
	t        *testing.T
	ca       *pki.CA
	clientCA *pki.CA // who vouches for agents, when not ca
	addr     string
	enroll   string
	standby  bool
	response *wardenv1.EnrollResponse

	mu       sync.Mutex
	server   *http.Server
	enroller *http.Server
	noAck    bool
	current  *stream
	streams  int
	renews   int
	events   map[string]int
	log      []*wardenv1.AgentMessage
	changed  chan struct{}
	tunnel   func(context.Context, *connect.BidiStream[wardenv1.TunnelFrame, wardenv1.TunnelFrame]) error
}

func newHub(t *testing.T, ca *pki.CA) *fakeHub {
	h := &fakeHub{t: t, ca: ca, events: map[string]int{}, changed: make(chan struct{})}
	h.addr = h.serveAgents("127.0.0.1:0")
	t.Cleanup(h.stop)
	return h
}

func (h *fakeHub) serveAgents(addr string) string {
	cert, err := h.ca.IssueServer(nil, []net.IP{net.ParseIP("127.0.0.1")}, 24*time.Hour*400)
	if err != nil {
		h.t.Fatal(err)
	}
	clients := h.ca
	if h.clientCA != nil {
		clients = h.clientCA
	}
	conf, err := pki.AgentPortConfig(cert, []*x509Cert{clients.Certificate()}, noRevocations{}, time.Now)
	if err != nil {
		h.t.Fatal(err)
	}
	l, err := net.Listen("tcp", addr)
	// A restarted hub needs its old port, which a passing connection may hold.
	for i := 0; errors.Is(err, syscall.EADDRINUSE) && i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
		l, err = net.Listen("tcp", addr)
	}
	if err != nil {
		h.t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(wardenv1connect.NewAgentServiceHandler(h))
	srv := &http.Server{Handler: mux, TLSConfig: conf, ErrorLog: discardLog()}
	h.mu.Lock()
	h.server = srv
	h.mu.Unlock()
	go func() { _ = srv.ServeTLS(l, "", "") }()
	return l.Addr().String()
}

func (h *fakeHub) serveEnrollment() {
	cert, err := h.ca.IssueServer(nil, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(wardenv1connect.NewEnrollmentServiceHandler(h))
	h.enroller = &http.Server{Handler: mux, TLSConfig: pki.EnrollmentPortConfig(cert), ErrorLog: discardLog()}
	h.enroll = l.Addr().String()
	go func() { _ = h.enroller.ServeTLS(l, "", "") }()
}

func (h *fakeHub) stop() {
	h.mu.Lock()
	srv, en := h.server, h.enroller
	h.mu.Unlock()
	_ = srv.Close()
	if en != nil {
		_ = en.Close()
	}
}

// restart forgets the old connection and listens on the same address again.
func (h *fakeHub) restart() {
	h.mu.Lock()
	h.current = nil
	h.mu.Unlock()
	h.serveAgents(h.addr)
}

func (h *fakeHub) Enroll(_ context.Context, req *connect.Request[wardenv1.EnrollRequest]) (*connect.Response[wardenv1.EnrollResponse], error) {
	if req.Msg.GetToken() != "token" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("bad token"))
	}
	der, err := h.ca.IssueClient(req.Msg.GetCsrDer(), testServer)
	if err != nil {
		return nil, err
	}
	res := proto.Clone(h.response).(*wardenv1.EnrollResponse)
	res.ServerId, res.CertificateDer = testServer, der
	return connect.NewResponse(res), nil
}

func (h *fakeHub) RenewCertificate(_ context.Context, req *connect.Request[wardenv1.RenewCertificateRequest]) (*connect.Response[wardenv1.RenewCertificateResponse], error) {
	der, err := h.ca.IssueClient(req.Msg.GetCsrDer(), testServer)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.renews++
	h.bump()
	h.mu.Unlock()
	return connect.NewResponse(&wardenv1.RenewCertificateResponse{CertificateDer: der}), nil
}

func (h *fakeHub) Tunnel(ctx context.Context, s *connect.BidiStream[wardenv1.TunnelFrame, wardenv1.TunnelFrame]) error {
	return h.tunnel(ctx, s)
}

// bump wakes waiters. h.mu is held.
func (h *fakeHub) bump() {
	close(h.changed)
	h.changed = make(chan struct{})
}

func (h *fakeHub) Connect(_ context.Context, s *connect.BidiStream[wardenv1.AgentMessage, wardenv1.HubMessage]) error {
	st := &stream{s: s}
	first, err := s.Receive()
	if err != nil {
		return err
	}
	if err := st.send(&wardenv1.HubMessage{Body: &wardenv1.HubMessage_Welcome{Welcome: &wardenv1.Welcome{HubTime: timestamppb.Now(), Standby: h.standby}}}); err != nil {
		return err
	}
	h.mu.Lock()
	h.current = st
	h.streams++
	h.log = append(h.log, first)
	h.bump()
	h.mu.Unlock()
	// The handler must not return while a test is pushing to the stream.
	defer func() {
		st.mu.Lock()
		st.s = nil
		st.mu.Unlock()
	}()
	for {
		m, err := s.Receive()
		if err != nil {
			return err
		}
		h.mu.Lock()
		h.log = append(h.log, m)
		var ids []string
		for _, e := range m.GetEvents().GetEvents() {
			h.events[e.GetId()]++
			ids = append(ids, e.GetId())
		}
		ack := !h.noAck && len(ids) > 0
		h.bump()
		h.mu.Unlock()
		if ack {
			if err := st.send(&wardenv1.HubMessage{Body: &wardenv1.HubMessage_EventAck{EventAck: &wardenv1.EventAck{EventIds: ids}}}); err != nil {
				return err
			}
		}
	}
}

// wait blocks until cond holds, which is checked under the lock.
func (h *fakeHub) wait(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		h.mu.Lock()
		ok, changed := cond(), h.changed
		h.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			h.t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (h *fakeHub) connected() {
	h.t.Helper()
	h.wait("a connection", func() bool { return h.current != nil })
}

// push sends a command on the newest connection, trying again when that one
// is just being replaced.
func (h *fakeHub) push(signed *wardenv1.SignedCommand) {
	h.t.Helper()
	m := &wardenv1.HubMessage{Body: &wardenv1.HubMessage_Command{Command: signed}}
	for range 200 {
		h.connected()
		h.mu.Lock()
		st := h.current
		h.mu.Unlock()
		st.mu.Lock()
		var err error = errors.New("closed")
		if st.s != nil {
			err = st.s.Send(m)
		}
		st.mu.Unlock()
		if err == nil {
			return
		}
		<-time.After(10 * time.Millisecond)
	}
	h.t.Fatal("push command")
}

// result waits for the nth (from 1) result of a command.
func (h *fakeHub) result(id string, nth int) *wardenv1.CommandResult {
	h.t.Helper()
	var found *wardenv1.CommandResult
	h.wait("the result of "+id, func() bool {
		n := 0
		for _, m := range h.log {
			if r := m.GetCommandResult(); r != nil && r.GetCommandId() == id {
				if n++; n == nth {
					found = r
					return true
				}
			}
		}
		return false
	})
	return found
}

func (h *fakeHub) find(what string, match func(*wardenv1.AgentMessage) bool) {
	h.t.Helper()
	h.wait(what, func() bool {
		for _, m := range h.log {
			if match(m) {
				return true
			}
		}
		return false
	})
}

func (h *fakeHub) eventKind(kind string) {
	h.t.Helper()
	h.find("an event "+kind, func(m *wardenv1.AgentMessage) bool {
		for _, e := range m.GetEvents().GetEvents() {
			if e.GetKind() == kind {
				return true
			}
		}
		return false
	})
}

type harness struct {
	t       *testing.T
	ca      *pki.CA
	hub     *fakeHub
	standby *fakeHub
	keys    keys
	other   keys // the standby's
	dir     string
	sshDir  string
	seq     map[string]uint64
}

func newHarness(t *testing.T, withStandby bool) *harness {
	t.Helper()
	ca, err := pki.LoadOrCreate(filepath.Join(t.TempDir(), "ca.pem"), "test hub", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, ca: ca, keys: newKeys(t, ""), other: newKeys(t, "-b"),
		dir: filepath.Join(t.TempDir(), "state"), sshDir: t.TempDir(), seq: map[string]uint64{}}
	h.hub = newHub(t, ca)
	trust := proto.Clone(h.keys.bundle).(*wardenv1.TrustBundle)
	hubs := []*wardenv1.HubEndpoint{{Url: "https://" + h.hub.addr}}
	if withStandby {
		h.standby = newHub(t, ca)
		h.standby.standby = true
		trust.Keys = append(trust.Keys, h.other.bundle.Keys...)
		hubs = append(hubs, &wardenv1.HubEndpoint{Url: "https://" + h.standby.addr, Standby: true})
	}
	h.hub.response = &wardenv1.EnrollResponse{CaChainDer: [][]byte{ca.Certificate().Raw}, Trust: trust, Hubs: hubs}
	h.hub.serveEnrollment()
	return h
}

func (h *harness) enroll() {
	h.t.Helper()
	_, _, err := Enroll(context.Background(), EnrollOptions{
		Hub: h.hub.enroll, Fingerprint: pki.Fingerprint(h.ca.Certificate()), Token: "token",
		StateDir: h.dir, SSHDir: h.sshDir,
	})
	if err != nil {
		h.t.Fatal(err)
	}
}

func fast() Timing {
	return Timing{
		Heartbeat: 30 * time.Millisecond, Flush: 10 * time.Millisecond, State: 100 * time.Millisecond,
		Settle: 200 * time.Millisecond, BackoffMin: 5 * time.Millisecond, BackoffMax: 40 * time.Millisecond,
		LeaderLost: 100 * time.Millisecond, ModuleDelay: time.Millisecond, Tick: 20 * time.Millisecond,
	}
}

// freeDisk makes the spool see a disk with this fraction free: the tests must
// not depend on how full the machine running them is.
func freeDisk(fraction float64) spool.Options {
	return spool.Options{Free: func(string) (float64, error) { return fraction, nil }}
}

func (h *harness) config() Config {
	return Config{StateDir: h.dir, SSHDir: h.sshDir, Version: "1.0.0", Timing: fast(), Logger: testLogger(), Spool: freeDisk(0.5)}
}

type running struct {
	*Agent
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func (r *running) stop() error {
	r.once.Do(func() {
		r.cancel()
		select {
		case r.err = <-r.done:
		case <-time.After(10 * time.Second):
			r.err = errors.New("the agent did not stop")
		}
	})
	return r.err
}

func (h *harness) start(cfg Config, deps Deps, modules ...Module) *running {
	h.t.Helper()
	a, err := New(cfg, deps)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, m := range modules {
		a.AddModule(m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{Agent: a, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- a.Run(ctx) }()
	h.t.Cleanup(func() {
		if err := r.stop(); err != nil && !errors.Is(err, ErrRestart) {
			h.t.Errorf("stop: %v", err)
		}
	})
	return r
}

// command builds a command with the next sequence of its signer.
func (h *harness) command(s *command.Signer, edit func(*wardenv1.Command)) (string, *wardenv1.SignedCommand) {
	h.t.Helper()
	h.seq[s.KeyID()]++
	cmd := &wardenv1.Command{
		Id: uuid.NewString(), ServerId: testServer, Sequence: h.seq[s.KeyID()],
		IssuedAt: timestamppb.Now(), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	}
	edit(cmd)
	signed, err := s.Sign(cmd)
	if err != nil {
		h.t.Fatal(err)
	}
	return cmd.Id, signed
}

func freeze(c *wardenv1.Command) {
	c.Body = &wardenv1.Command_FreezeWorkload{FreezeWorkload: &wardenv1.FreezeWorkload{
		Workload: &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_ContainerId{ContainerId: "c1"}}}}
}

func apply(revision uint64) func(*wardenv1.Command) {
	return func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_ApplyFirewall{ApplyFirewall: &wardenv1.ApplyFirewall{Spec: &wardenv1.FirewallSpec{Revision: revision}}}
	}
}

func goroutines() int {
	goruntime.GC()
	return goruntime.NumGoroutine()
}
