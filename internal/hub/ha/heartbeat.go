package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"warden/internal/hub/adapter/probe"
)

// HeartbeatOptions configures the ping to a monitoring service that raises the
// alarm when the hubs fall silent.
type HeartbeatOptions struct {
	URL       string // holds the check's secret
	AllowHTTP bool
	Guard     probe.Guard
	HTTP      *http.Client  // replaces the guarded client
	Interval  time.Duration // 1 minute
	Healthy   func() bool   // no ping while it returns false
	Now       func() time.Time
	Logger    *slog.Logger
}

// String hides the address.
func (HeartbeatOptions) String() string { return "HeartbeatOptions{redacted}" }

// Heartbeat pings the service.
type Heartbeat struct {
	o      HeartbeatOptions
	url    func() string
	client *http.Client

	mu     sync.Mutex
	lastOK time.Time
	last   string
}

// NewHeartbeat checks the address.
func NewHeartbeat(o HeartbeatOptions) (*Heartbeat, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(o.AllowHTTP && u.Scheme == "http")) {
		return nil, errors.New("ha: heartbeat address must be an https URL")
	}
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	client := o.Guard.HTTPClient(15*time.Second, nil)
	if o.HTTP != nil {
		client = o.HTTP
	}
	target := o.URL
	o.URL = ""
	return &Heartbeat{o: o, url: func() string { return target }, client: client}, nil
}

// Ping sends one heartbeat. Errors do not carry the address.
func (h *Heartbeat) Ping(ctx context.Context) error {
	err := h.ping(ctx)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.last = err.Error()
	} else {
		h.lastOK, h.last = h.o.Now(), ""
	}
	return err
}

func (h *Heartbeat) ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url(), nil)
	if err != nil {
		return errors.New("ha: heartbeat: invalid address")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Timeout() {
			return errors.New("ha: heartbeat: timed out")
		}
		return errors.New("ha: heartbeat: connection failed")
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("ha: heartbeat: status %d", resp.StatusCode)
	}
	return nil
}

// Status returns the last success and, when the last ping failed, why.
func (h *Heartbeat) Status() (lastOK time.Time, lastError string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastOK, h.last
}

// Run pings until ctx ends.
func (h *Heartbeat) Run(ctx context.Context) {
	every(ctx, h.o.Interval, func() {
		if h.o.Healthy != nil && !h.o.Healthy() {
			return
		}
		if err := h.Ping(ctx); err != nil && ctx.Err() == nil {
			h.o.Logger.Warn("heartbeat failed", "error", err)
		}
	})
}
