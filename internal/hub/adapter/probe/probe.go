package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Kind says how a target is checked.
type Kind string

// Kinds of check.
const (
	HTTP Kind = "http" // Address is an http or https URL
	TCP  Kind = "tcp"  // Address is host:port
	TLS  Kind = "tls"  // Address is host:port
)

// MaxTargets is how many targets one round checks; more are ignored.
const MaxTargets = 500

// Target is one service to check.
type Target struct {
	ID           string
	Kind         Kind
	Address      string
	ExpectStatus int // HTTP only; 0 accepts any status below 400
}

// Result is the outcome of one check.
type Result struct {
	TargetID      string
	Up            bool
	Latency       time.Duration
	StatusCode    int
	CertExpiresAt time.Time // earliest expiry in the presented chain
	Error         string    // a short reason without the address
	CheckedAt     time.Time
}

// Options configures a Prober. Zero fields take the defaults.
type Options struct {
	Guard       Guard
	Timeout     time.Duration // 10 seconds
	Concurrency int           // 8
	Interval    time.Duration // 60 seconds
	RootCAs     *x509.CertPool
	Now         func() time.Time
}

// Prober runs checks.
type Prober struct {
	o     Options
	slots chan struct{}
}

// New returns a Prober.
func New(o Options) *Prober {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Prober{o: o, slots: make(chan struct{}, o.Concurrency)}
}

// Check runs one check, waiting for a free slot.
func (p *Prober) Check(ctx context.Context, t Target) Result {
	r := Result{TargetID: t.ID}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		r.Error, r.CheckedAt = "cancelled", p.o.Now()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	start := p.o.Now()
	switch t.Kind {
	case HTTP:
		p.http(ctx, t, &r)
	case TCP:
		conn, err := p.o.Guard.Dialer(p.o.Timeout).DialContext(ctx, "tcp", t.Address)
		if err != nil {
			r.Error = reason(err)
			break
		}
		conn.Close()
		r.Up = true
	case TLS:
		p.tls(ctx, t, &r)
	default:
		r.Error = "unknown kind of check"
	}
	r.CheckedAt = p.o.Now()
	r.Latency = r.CheckedAt.Sub(start)
	return r
}

func (p *Prober) http(ctx context.Context, t Target, r *Result) {
	u, err := url.Parse(t.Address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		r.Error = "invalid URL"
		return
	}
	client := p.o.Guard.HTTPClient(p.o.Timeout, &tls.Config{RootCAs: p.o.RootCAs, MinVersion: tls.VersionTLS12})
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		r.Error = "invalid URL"
		return
	}
	req.Header.Set("User-Agent", "warden-probe")
	resp, err := client.Do(req)
	if err != nil {
		r.Error = reason(err)
		return
	}
	resp.Body.Close()
	r.StatusCode = resp.StatusCode
	if resp.TLS != nil {
		r.CertExpiresAt = earliest(resp.TLS.PeerCertificates)
	}
	if t.ExpectStatus != 0 {
		r.Up = resp.StatusCode == t.ExpectStatus
	} else {
		r.Up = resp.StatusCode < 400
	}
	if !r.Up {
		r.Error = "unexpected status"
	}
}

func (p *Prober) tls(ctx context.Context, t Target, r *Result) {
	host, _, err := net.SplitHostPort(t.Address)
	if err != nil {
		r.Error = "invalid address"
		return
	}
	raw, err := p.o.Guard.Dialer(p.o.Timeout).DialContext(ctx, "tcp", t.Address)
	if err != nil {
		r.Error = reason(err)
		return
	}
	defer raw.Close()
	// Verification is done below so that the expiry of a bad certificate is
	// still reported. Nothing is sent over this connection.
	conn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		r.Error = reason(err)
		return
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		r.Error = "no certificate"
		return
	}
	r.CertExpiresAt = earliest(certs)
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{DNSName: host, Roots: p.o.RootCAs, Intermediates: inter, CurrentTime: p.o.Now()})
	if err != nil {
		r.Error = "certificate is not valid"
		return
	}
	r.Up = true
}

func earliest(certs []*x509.Certificate) time.Time {
	var at time.Time
	for _, c := range certs {
		if at.IsZero() || c.NotAfter.Before(at) {
			at = c.NotAfter
		}
	}
	return at
}

// reason reduces an error to a fixed phrase: the text of network errors holds
// addresses and, for URLs, whatever secrets their query carries.
func reason(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var ne net.Error
	switch {
	case errors.Is(err, ErrBlockedAddress):
		return "destination address is not allowed"
	case errors.As(err, &dns):
		return "name not resolved"
	case errors.As(err, &cert):
		return "certificate is not valid"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timed out"
	case strings.Contains(err.Error(), "connection refused"):
		return "connection refused"
	default:
		return "connection failed"
	}
}

// CheckAll checks the targets with bounded concurrency and returns results in
// the order of the targets.
func (p *Prober) CheckAll(ctx context.Context, targets []Target) []Result {
	targets = targets[:min(len(targets), MaxTargets)]
	out := make([]Result, len(targets))
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(p.o.Concurrency, len(targets)) {
		wg.Go(func() {
			for i := range next {
				out[i] = p.Check(ctx, targets[i])
			}
		})
	}
	for i := range targets {
		next <- i
	}
	close(next)
	wg.Wait()
	return out
}

// Run checks the targets now and then every interval until ctx ends. A round
// that overruns delays the next one; rounds never overlap.
func (p *Prober) Run(ctx context.Context, targets func() []Target, sink func(Result)) {
	tick := time.NewTicker(p.o.Interval)
	defer tick.Stop()
	for {
		results := p.CheckAll(ctx, targets())
		if ctx.Err() != nil {
			return
		}
		for _, r := range results {
			sink(r)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
