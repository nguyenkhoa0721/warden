package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
)

// LimitOptions sets request rates. Zero fields take the defaults.
type LimitOptions struct {
	PerIP      rate.Limit // 20 a second
	IPBurst    int        // 200
	PerUser    rate.Limit // 20 a second
	UserBurst  int        // 100
	MaxEntries int        // 4096 addresses and users remembered
	Now        func() time.Time
}

// Limits holds the rate limiters.
type Limits struct {
	ip, user keyed
	// codes slows guessing at setup and recovery codes.
	codes *auth.Limiter
	now   func() time.Time
}

// NewLimits returns limiters.
func NewLimits(o LimitOptions) *Limits {
	if o.PerIP == 0 {
		o.PerIP = 20
	}
	if o.IPBurst == 0 {
		o.IPBurst = 200
	}
	if o.PerUser == 0 {
		o.PerUser = 20
	}
	if o.UserBurst == 0 {
		o.UserBurst = 100
	}
	if o.MaxEntries == 0 {
		o.MaxEntries = 4096
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Limits{
		ip:    keyed{rate: o.PerIP, burst: o.IPBurst, max: o.MaxEntries},
		user:  keyed{rate: o.PerUser, burst: o.UserBurst, max: o.MaxEntries},
		codes: auth.NewAddressLimiter(o.Now), now: o.Now,
	}
}

type keyed struct {
	rate  rate.Limit
	burst int
	max   int
	mu    sync.Mutex
	m     map[string]*rate.Limiter
}

func (k *keyed) allow(key string, now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	l := k.m[key]
	if l == nil {
		if k.m == nil {
			k.m = map[string]*rate.Limiter{}
		}
		for old := range k.m {
			if len(k.m) < k.max {
				break
			}
			delete(k.m, old)
		}
		l = rate.NewLimiter(k.rate, k.burst)
		k.m[key] = l
	}
	return l.AllowN(now, 1)
}

// clientIP is the peer, or what the trusted proxy says the peer was.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !s.trusted(peer) {
		return peer
	}
	// The rightmost entry that no trusted proxy wrote; anything to its left was
	// written by the client.
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(chain) - 1; i >= 0 && i >= len(chain)-8; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			break
		}
		if peer = a.Unmap(); !s.trusted(peer) {
			break
		}
	}
	return peer
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ipKey groups an IPv6 /64, which one client can use at will.
func ipKey(a netip.Addr) string {
	if a.Is6() {
		p, err := a.Prefix(64)
		if err == nil {
			return p.String()
		}
	}
	return a.String()
}

type requestInfo struct {
	id     string
	ip     netip.Addr
	userID string
}

type infoKey struct{}

func info(ctx context.Context) *requestInfo {
	if v, ok := ctx.Value(infoKey{}).(*requestInfo); ok {
		return v
	}
	return &requestInfo{}
}

// recorder remembers the status for the log and whether an answer started.
type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && code >= 200 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Flush implements http.Flusher.
func (r *recorder) Flush() { _ = http.NewResponseController(r.ResponseWriter).Flush() }

// Hijack implements http.Hijacker for the terminal's WebSocket.
func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil {
		r.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

// ServeHTTP gives every request an ID, a log line and a panic guard, and
// refuses foreign Host names and addresses that ask too much.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := s.limits.now()
	var id [8]byte
	rand.Read(id[:])
	in := &requestInfo{id: hex.EncodeToString(id[:]), ip: s.clientIP(r)}
	r = r.WithContext(context.WithValue(r.Context(), infoKey{}, in))
	rec := &recorder{ResponseWriter: w}
	rec.Header().Set("X-Request-Id", in.id)
	// The pattern, never the path: paths hold secrets and query strings codes.
	pattern := ""
	defer func() {
		if p := recover(); p != nil {
			if err, ok := p.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(p)
			}
			s.log.Error("request panicked", "request_id", in.id, "route", pattern, "panic", p, "stack", string(debug.Stack()))
			if rec.status == 0 {
				writeError(rec, http.StatusInternalServerError, codeInternal, internalMessage)
			}
		}
		s.log.Info("request", "request_id", in.id, "method", logMethod(r.Method), "route", pattern,
			"status", rec.status, "ms", s.limits.now().Sub(start).Milliseconds(), "ip", in.ip.String(), "user", in.userID)
	}()

	// Health checks come from loopback and the other hub and say almost nothing.
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		pattern = "/healthz"
		securityHeaders(rec.Header())
		writeJSON(rec, http.StatusOK, map[string]any{"ok": true, "standby": s.cfg.Hub(r.Context()).Standby})
		return
	}
	if !s.hosts[strings.ToLower(r.Host)] {
		securityHeaders(rec.Header())
		writeError(rec, http.StatusMisdirectedRequest, ops.CodeInvalid, "host name is wrong")
		return
	}
	if !s.limits.ip.allow(ipKey(in.ip), s.limits.now()) {
		securityHeaders(rec.Header())
		refuseRate(rec)
		return
	}
	_, pattern = s.mux.Handler(r)
	s.mux.ServeHTTP(rec, r)
}

func logMethod(m string) string {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return m
	}
	return "other"
}

func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Cache-Control", "no-store")
}

func refuseRate(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeError(w, http.StatusTooManyRequests, ops.CodeRateLimited, ops.ErrRateLimited.Message)
}

// guard puts CSRF, session, role, rate and size checks in front of a route.
func (s *Server) guard(rt route) http.Handler {
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, ok := auth.UserFrom(r.Context()); ok {
			info(r.Context()).userID = u.ID
			if !s.limits.user.allow(u.ID, s.limits.now()) {
				refuseRate(w)
				return
			}
		}
		if !rt.long {
			ctx, cancel := context.WithTimeout(r.Context(), callTimeout)
			defer cancel()
			r = r.WithContext(ctx)
		}
		r.Body = http.MaxBytesReader(w, r.Body, rt.body)
		if err := rt.handle(s, w, r); err != nil {
			s.fail(w, r, err)
		}
	})
	switch rt.Access {
	case Viewer:
		h = s.cfg.Auth.Require(auth.RoleViewer, h)
	case Operator:
		h = s.cfg.Auth.Require(auth.RoleOperator, h)
	case Owner:
		h = s.cfg.Auth.Require(auth.RoleOwner, h)
	}
	if rt.Access != External {
		h = s.cfg.Auth.CSRF(h)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		h.ServeHTTP(w, r)
	})
}

func (s *Server) public(f func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		f(w, r)
	})
}

// mcp passes a request on: the MCP handler authenticates on its own, with a
// bearer token that no browser sends by itself.
func (s *Server) mcp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		// A browser page of another origin must not drive an AI endpoint.
		if o := r.Header.Get("Origin"); o != "" && o != s.cfg.Origin {
			writeError(w, http.StatusForbidden, ops.CodeForbidden, ops.ErrForbidden.Message)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, mcpBody)
		// It decides by address who may connect, which behind a proxy only
		// the proxy knows.
		if ip := info(r.Context()).ip; ip.IsValid() {
			r.RemoteAddr = netipPort(ip)
		}
		// Its streams stay open; it bounds them itself.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		next.ServeHTTP(w, r)
	})
}

// actor is the signed-in person of a request that passed guard.
func actor(r *http.Request) ops.Actor {
	u, _ := auth.UserFrom(r.Context())
	return ops.UserActor(u.ID, u.Name, string(u.Role))
}

func atoi(v string, fallback int) (int, error) {
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, ops.ErrInvalid
	}
	return n, nil
}
