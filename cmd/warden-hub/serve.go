package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"warden/internal/hub/app"
	"warden/internal/hub/webui"
)

const (
	shutdownTimeout = 20 * time.Second
	maxHeaderBytes  = 32 << 10
	maxBrowsers     = 1024
	maxAgents       = 2048
	maxEnrolling    = 64
)

// limited refuses to hold more than a fixed number of connections.
type limited struct {
	net.Listener
	slots chan struct{}
}

func limit(l net.Listener, n int) net.Listener { return &limited{l, make(chan struct{}, n)} }

func (l *limited) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &slot{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			c.Close()
		}
	}
}

type slot struct {
	net.Conn
	release func()
}

func (c *slot) Close() error {
	defer c.release()
	return c.Conn.Close()
}

type listener struct {
	name   string
	server *http.Server
	l      net.Listener
	tls    bool
}

// servers opens the three ports. Nothing is served yet.
func servers(c *config, hub *app.App, log *slog.Logger) (out []listener, err error) {
	defer func() {
		if err != nil {
			for _, s := range out {
				s.l.Close()
			}
		}
	}()
	agentTLS, err := hub.AgentTLS()
	if err != nil {
		return nil, err
	}
	enrollTLS, err := hub.EnrollmentTLS()
	if err != nil {
		return nil, err
	}
	var webTLS *tls.Config
	if c.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(c.tlsCert, c.tlsKey)
		if err != nil {
			return nil, fmt.Errorf("load the UI certificate: %w", err)
		}
		webTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	errorLog := slog.NewLogLogger(log.Handler(), slog.LevelDebug)
	open := func(name, address string, max int, s *http.Server) error {
		l, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("listen for %s: %w", name, err)
		}
		s.ErrorLog, s.MaxHeaderBytes = errorLog, maxHeaderBytes
		if s.ReadHeaderTimeout == 0 {
			s.ReadHeaderTimeout = 10 * time.Second
		}
		s.IdleTimeout = 2 * time.Minute
		out = append(out, listener{name: name, server: s, l: limit(l, max), tls: s.TLSConfig != nil})
		return nil
	}
	// The stream, the terminal and downloads set their own deadlines.
	if err := open("browsers", c.httpListen, maxBrowsers, &http.Server{Handler: hub.Web(), TLSConfig: webTLS,
		ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}); err != nil {
		return out, err
	}
	// An agent's stream stays open for as long as the agent runs.
	if err := open("agents", c.agentListen, maxAgents, &http.Server{Handler: hub.Agents(), TLSConfig: agentTLS,
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 32, SendPingTimeout: time.Minute}}); err != nil {
		return out, err
	}
	if err := open("enrollment", c.enrollListen, maxEnrolling, &http.Server{Handler: hub.Enrollment(), TLSConfig: enrollTLS,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second}); err != nil {
		return out, err
	}
	return out, nil
}

// serve runs the hub until ctx ends. ready, if set, is told the addresses.
func serve(ctx context.Context, c *config, log *slog.Logger, ready func(map[string]net.Addr)) error {
	for _, w := range c.warnings {
		log.Warn(w)
	}
	c.app.Log, c.app.UI = log, webui.Handler()
	hub, err := app.New(ctx, c.app)
	if err != nil {
		return err
	}
	closeHub := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return hub.Close(ctx)
	}
	all, err := servers(c, hub, log)
	if err != nil {
		return errors.Join(err, closeHub())
	}

	failed := make(chan error, len(all))
	var wg sync.WaitGroup
	addresses := map[string]net.Addr{}
	for _, s := range all {
		addresses[s.name] = s.l.Addr()
		wg.Go(func() {
			var err error
			if s.tls {
				err = s.server.ServeTLS(s.l, "", "")
			} else {
				err = s.server.Serve(s.l)
			}
			if !errors.Is(err, http.ErrServerClosed) {
				failed <- fmt.Errorf("serve %s: %w", s.name, err)
			}
		})
		log.Info("listening", "for", s.name, "address", s.l.Addr().String(), "tls", s.tls)
	}
	log.Info("hub started", "hub", hub.HubID(), "ca_fingerprint", fmt.Sprintf("%x", hub.Fingerprint()))
	if ready != nil {
		ready(addresses)
	}

	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	log.Info("shutting down")
	// Long-lived connections first, so that the listeners can finish.
	hub.Drain()
	stopping, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var stop sync.WaitGroup
	for _, s := range all {
		stop.Go(func() {
			if s.server.Shutdown(stopping) != nil {
				s.server.Close()
			}
		})
	}
	stop.Wait()
	wg.Wait()
	return errors.Join(err, closeHub())
}
