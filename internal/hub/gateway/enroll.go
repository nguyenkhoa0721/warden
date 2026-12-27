package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"google.golang.org/protobuf/proto"
	"net"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/time/rate"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/hub/store"
	"warden/internal/pki"
)

const (
	maxEnrollBody    = 64 << 10
	maxEnrollSources = 4096
)

// enrollLimiter slows token guessing and certificate floods.
type enrollLimiter struct {
	now    func() time.Time
	mu     sync.Mutex
	global *rate.Limiter
	source map[string]*rate.Limiter
}

func newEnrollLimiter(now func() time.Time) *enrollLimiter {
	return &enrollLimiter{now: now, global: rate.NewLimiter(2, 60), source: map[string]*rate.Limiter{}}
}

func (l *enrollLimiter) allow(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	s := l.source[source]
	if s == nil {
		if len(l.source) >= maxEnrollSources {
			clear(l.source)
		}
		s = rate.NewLimiter(rate.Every(12*time.Second), 5)
		l.source[source] = s
	}
	// The source is charged first, so one of them cannot drain the shared bucket.
	return s.AllowN(now, 1) && l.global.AllowN(now, 1)
}

type sourceKey struct{}

// EnrollHandler serves EnrollmentService and nothing else, for the listener
// that asks for no client certificate.
func (g *Gateway) EnrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(wardenv1connect.NewEnrollmentServiceHandler(enrollService{g}, connect.WithReadMaxBytes(maxEnrollBody)))
	return http.MaxBytesHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, host)))
	}), maxEnrollBody)
}

type enrollService struct{ g *Gateway }

// Enroll spends a single-use token and issues the agent's identity.
func (s enrollService) Enroll(ctx context.Context, req *connect.Request[wardenv1.EnrollRequest]) (*connect.Response[wardenv1.EnrollResponse], error) {
	g := s.g
	source, _ := ctx.Value(sourceKey{}).(string)
	if !g.enroll.allow(source) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests"))
	}
	m := req.Msg
	// Checked before the token is spent, so a bad request does not waste it.
	if _, err := pki.ParseCSR(m.GetCsrDer()); err != nil || len(m.GetToken()) > 256 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid request"))
	}
	// Also before the token: without the term the agent would refuse every command.
	term, _, err := g.Leadership(ctx)
	if err != nil {
		g.log.Error("read leadership term", "error", err)
		return nil, connect.NewError(connect.CodeInternal, errors.New("enrollment failed"))
	}
	serverID, err := g.store.ConsumeEnrollmentToken(ctx, m.GetToken())
	if errors.Is(err, store.ErrNotFound) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("token is unknown, used or expired"))
	}
	if err != nil {
		g.log.Error("consume enrollment token", "error", err)
		return nil, connect.NewError(connect.CodeInternal, errors.New("enrollment failed"))
	}
	der, err := g.cfg.CA.IssueClient(m.GetCsrDer(), serverID)
	if err == nil {
		// A new identity replaces the old one, which may be on a lost machine.
		if err = g.store.RevokeCertificates(ctx, serverID); err == nil {
			err = g.recordCertificate(ctx, serverID, der)
		}
	}
	if err != nil {
		g.log.Error("issue certificate", "server_id", serverID, "error", err)
		return nil, connect.NewError(connect.CodeInternal, errors.New("enrollment failed"))
	}
	g.Disconnect(serverID)
	g.forgetIdentity(ctx, serverID)
	g.hostInfo(ctx, serverID, "", m.GetHost())
	if _, err := g.store.AppendAudit(ctx, store.AuditEntry{
		ActorType: store.ActorServer, Actor: g.Named(ctx, serverID), Action: "server.enroll", Target: g.Named(ctx, serverID), Detail: "from " + source,
	}); err != nil {
		g.log.Error("audit enrollment", "error", err)
	}
	g.changed("server", serverID)
	// Whatever the server trusted before this enrollment is gone.
	g.saveState(ctx, serverID, StateTrustedHub, HubTrustID(g.cfg.Peer))
	g.saveState(ctx, serverID, StateAgentTerm, term)
	return connect.NewResponse(&wardenv1.EnrollResponse{
		ServerId: serverID, CertificateDer: der, CaChainDer: g.caChain(),
		Trust: g.cfg.Trust, Hubs: g.cfg.Endpoints, Term: term,
	}), nil
}

func (g *Gateway) recordCertificate(ctx context.Context, serverID string, der []byte) error {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse issued certificate: %w", err)
	}
	sum := sha256.Sum256(der)
	return g.store.AddCertificate(ctx, store.Certificate{
		Serial: c.SerialNumber.Text(16), ServerID: serverID, Fingerprint: hex.EncodeToString(sum[:]),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter,
	})
}

// caChain is this hub's CA and the other hubs', so that an agent already knows
// the standby it may one day have to follow.
func (g *Gateway) caChain() [][]byte {
	out := [][]byte{g.cfg.CA.Certificate().Raw}
	if g.cfg.Peer != nil {
		out = append(out, g.cfg.Peer.GetCaDer())
	}
	return out
}

// StateTrustedHub is the server state naming the other hub that server trusts:
// a HubTrustID, or "" for none.
const StateTrustedHub = store.StateTrustedHub

// HubTrustID identifies everything a server was told about another hub, so
// that a changed address, CA or key counts as not yet trusted.
func HubTrustID(h *wardenv1.TrustedHub) string {
	if h == nil {
		return ""
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(h)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
