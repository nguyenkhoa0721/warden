// Package terminal serves the web terminal: a WebSocket on one side and, on the
// other, an SSH session that runs in the hub over the agent's tunnel with the
// certificate the approval produced. It asks sshd for a PTY and a shell and
// nothing else: no agent, port or X11 forwarding.
package terminal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"warden/internal/hub/ops"
)

const (
	maxFrame     = 32 << 10
	dialTimeout  = 30 * time.Second
	writeTimeout = 10 * time.Second
	maxSize      = 1000
)

// HostKeys gives the SSH host keys a server's agent reported. sshd must
// present one of them; a server with none gets no terminal.
type HostKeys interface {
	HostKeys(ctx context.Context, serverID string) ([]ssh.PublicKey, error)
}

// Config configures a Manager.
type Config struct {
	// Origin is the hub's own, which the page opening the socket must have.
	Origin string
	// Take hands out an approved session once; ops.Service.TakeTerminal.
	Take func(ctx context.Context, a ops.Actor, id string) (*ops.Terminal, error)
	// Allowed reports whether the session may go on: the person is still signed
	// in with a role that allows it, and this hub still commands.
	Allowed func(ctx context.Context, tokenHash []byte, userID string) bool
	// Typed is told, at most once a minute, that the person of a session is
	// typing, so that the session does not count as idle; optional.
	Typed    func(ctx context.Context, tokenHash []byte)
	HostKeys HostKeys

	// Recorder records what the servers print; nil records nothing.
	Recorder *Recorder
	// Recorded is told where the recording of an ended session is.
	Recorded func(ctx context.Context, id, path string) error

	Idle        time.Duration // 15 minutes without input
	Total       time.Duration // 8 hours
	Check       time.Duration // 5 seconds between calls of Allowed
	MaxSessions int           // 20

	Log *slog.Logger
}

// Manager runs the terminal sessions. It is safe for concurrent use.
type Manager struct {
	cfg  Config
	host string

	mu     sync.Mutex
	live   map[*live]bool
	closed bool
	wg     sync.WaitGroup
}

type live struct {
	tokenHash string
	userID    string
	cancel    context.CancelCauseFunc
}

const typedEvery = time.Minute

// Why a session ended, as the browser is told.
var (
	errIdle      = errors.New("idle for too long")
	errTooLong   = errors.New("maximum session length reached")
	errSignedOut = errors.New("signed out or no longer allowed")
	errShutdown  = errors.New("the hub is shutting down or no longer in charge")
	errEnded     = errors.New("session ended")
)

// New returns a Manager.
func New(cfg Config) (*Manager, error) {
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Host == "" || cfg.Take == nil || cfg.Allowed == nil || cfg.HostKeys == nil {
		return nil, errors.New("terminal: origin, take, session check and host keys are required")
	}
	def := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&cfg.Idle, 15*time.Minute)
	def(&cfg.Total, 8*time.Hour)
	def(&cfg.Check, 5*time.Second)
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 20
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Manager{cfg: cfg, host: origin.Host, live: map[*live]bool{}}, nil
}

func (m *Manager) end(match func(*live) bool, why error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for l := range m.live {
		if match(l) {
			l.cancel(why)
		}
	}
}

// EndSession ends the terminals of one browser session, at logout.
func (m *Manager) EndSession(tokenHash []byte) {
	m.end(func(l *live) bool { return l.tokenHash == string(tokenHash) }, errSignedOut)
}

// EndUser ends every terminal of a user.
func (m *Manager) EndUser(userID string) {
	m.end(func(l *live) bool { return l.userID == userID }, errSignedOut)
}

// EndOthers ends a user's terminals but those of the browser session keep.
func (m *Manager) EndOthers(userID string, keep []byte) {
	m.end(func(l *live) bool { return l.userID == userID && l.tokenHash != string(keep) }, errSignedOut)
}

// EndAll ends every terminal, when the hub is demoted.
func (m *Manager) EndAll() { m.end(func(*live) bool { return true }, errShutdown) }

// Active returns how many sessions are running.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.live)
}

// Close ends every session, refuses new ones and waits for them.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.EndAll()
	m.wg.Wait()
}

func (m *Manager) register(l *live) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ops.ErrUnavailable
	}
	if len(m.live) >= m.cfg.MaxSessions {
		return ops.ErrRateLimited
	}
	m.live[l] = true
	m.wg.Add(1)
	return nil
}

// Serve upgrades the request for the session named by the path value "id" and
// returns when it is over. An error means nothing was written and the caller
// answers.
func (m *Manager) Serve(w http.ResponseWriter, r *http.Request, actor ops.Actor, tokenHash []byte) error {
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != m.cfg.Origin {
		return ops.ErrForbidden
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return ops.ErrInvalid
	}
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(r.Context()))
	defer cancel(errEnded)
	l := &live{tokenHash: string(tokenHash), userID: actor.ID, cancel: cancel}
	if err := m.register(l); err != nil {
		return err
	}
	defer func() {
		m.mu.Lock()
		delete(m.live, l)
		m.mu.Unlock()
		m.wg.Done()
	}()

	session, err := m.cfg.Take(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		return err
	}
	var recording *Recording
	// Close records the end; the recording's place is written after it.
	defer func() {
		session.Close()
		if recording == nil {
			return
		}
		recording.Close()
		if m.cfg.Recorded == nil {
			return
		}
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := m.cfg.Recorded(ctx, session.ID, recording.Path()); err != nil {
			m.cfg.Log.Error("note terminal recording", "error", err)
		}
	}()
	if m.cfg.Recorder != nil {
		if recording, err = m.cfg.Recorder.Start(session.ID); err != nil {
			return fmt.Errorf("start recording: %w", err)
		}
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: []string{m.host}, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		// Accept has answered.
		m.cfg.Log.Warn("terminal upgrade", "error", err)
		return nil
	}
	defer ws.CloseNow()
	ws.SetReadLimit(maxFrame)

	if err := m.run(ctx, ws, l, session, recording); err != nil {
		if context.Cause(ctx) != nil {
			sayGoodbye(ctx, ws)
			return nil
		}
		m.cfg.Log.Warn("terminal session", "server_id", session.ServerID, "error", err)
		reason := "cannot open the session"
		switch {
		case errors.Is(err, errHostKey):
			reason = "the server's host key does not match what its agent reported"
		case errors.Is(err, errNoHostKey):
			reason = "the server's agent has not reported its host keys"
		}
		_ = ws.Close(websocket.StatusInternalError, reason)
	}
	return nil
}

type output struct {
	ctx       context.Context
	ws        *websocket.Conn
	recording *Recording
	mu        sync.Mutex
}

// Write sends what the server printed to the browser.
func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.recording != nil {
		if _, err := o.recording.Write(p); err != nil {
			return 0, err
		}
	}
	ctx, cancel := context.WithTimeout(o.ctx, writeTimeout)
	defer cancel()
	for chunk := range slices.Chunk(p, maxFrame) {
		if err := o.ws.Write(ctx, websocket.MessageBinary, chunk); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// run connects to sshd and copies both ways until either side or ctx ends.
func (m *Manager) run(ctx context.Context, ws *websocket.Conn, l *live, t *ops.Terminal, recording *Recording) error {
	sshCtx, stop := context.WithCancel(ctx)
	defer stop()
	client, err := m.dial(sshCtx, t)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	defer client.Close()

	shell, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}
	stdin, err := shell.StdinPipe()
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	out := &output{ctx: ctx, ws: ws, recording: recording}
	shell.Stdout, shell.Stderr = out, out
	if err := shell.RequestPty("xterm-256color", 24, 80, nil); err != nil {
		return fmt.Errorf("request pty: %w", err)
	}
	if err := shell.Shell(); err != nil {
		return fmt.Errorf("start shell: %w", err)
	}

	input := make(chan struct{}, 1)
	ended := make(chan struct{})
	read := make(chan struct{})
	readCtx, stopReading := context.WithCancel(context.Background())
	workers.Add(2)
	go func() {
		defer workers.Done()
		defer close(ended)
		_ = shell.Wait() // any exit ends the session
	}()
	go func() {
		defer workers.Done()
		defer close(read)
		var told time.Time
		var resized func(cols, rows int)
		if recording != nil {
			resized = func(cols, rows int) {
				if err := recording.Resize(cols, rows); err != nil {
					m.cfg.Log.Warn("record terminal size", "error", err)
				}
			}
		}
		copyInput(readCtx, ws, shell, stdin, input, resized, func() {
			if m.cfg.Typed != nil && time.Since(told) >= typedEvery {
				told = time.Now()
				m.cfg.Typed(readCtx, []byte(l.tokenHash))
			}
		})
	}()

	idle := time.NewTimer(m.cfg.Idle)
	total := time.NewTimer(m.cfg.Total)
	check := time.NewTicker(m.cfg.Check)
	defer idle.Stop()
	defer total.Stop()
	defer check.Stop()
	for waiting := true; waiting; {
		select {
		case <-ctx.Done():
			waiting = false
		case <-ended:
			waiting = false
		case <-read:
			waiting = false
		case <-input:
			idle.Reset(m.cfg.Idle)
		case <-idle.C:
			l.cancel(errIdle)
		case <-total.C:
			l.cancel(errTooLong)
		case <-check.C:
			if !m.cfg.Allowed(ctx, []byte(l.tokenHash), l.userID) {
				l.cancel(errSignedOut)
			}
		}
	}
	client.Close()
	// Say why while the reader is still there to take the browser's answer.
	sayGoodbye(ctx, ws)
	stopReading()
	return nil
}

// sayGoodbye closes the socket with the reason the session ended.
func sayGoodbye(ctx context.Context, ws *websocket.Conn) {
	code, reason := websocket.StatusNormalClosure, errEnded.Error()
	if why := context.Cause(ctx); why != nil && !errors.Is(why, errEnded) {
		code, reason = websocket.StatusPolicyViolation, why.Error()
	}
	// The browser may already be gone.
	_ = ws.Close(code, reason)
}

// copyInput passes keystrokes and window sizes on until the browser leaves or
// sends something else.
func copyInput(ctx context.Context, ws *websocket.Conn, shell *ssh.Session, stdin io.Writer, input chan<- struct{},
	resized func(cols, rows int), typed func()) {
	for {
		kind, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		if kind == websocket.MessageBinary {
			if _, err := stdin.Write(data); err != nil {
				return
			}
			typed()
		} else {
			cols, rows, valid := resize(data)
			if !valid || shell.WindowChange(rows, cols) != nil {
				return
			}
			if resized != nil {
				resized(cols, rows)
			}
		}
		select {
		case input <- struct{}{}:
		default:
		}
	}
}

// resize reads the only text frame there is.
func resize(data []byte) (cols, rows int, ok bool) {
	var v struct {
		Type string `json:"type"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		return 0, 0, false
	}
	if _, err := d.Token(); err != io.EOF {
		return 0, 0, false
	}
	if v.Type != "resize" || v.Cols < 1 || v.Cols > maxSize || v.Rows < 1 || v.Rows > maxSize {
		return 0, 0, false
	}
	return v.Cols, v.Rows, true
}
