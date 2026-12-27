package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/alert"
	"warden/internal/hub/gateway"
	"warden/internal/hub/ha"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

const (
	standbyHeader = "X-Warden-Standby"
	standbyDir    = "standby"
	viewHold      = 10 * time.Minute
)

func verifyCopy(ctx context.Context, path string) error {
	return store.Verify(ctx, store.CoreDB, path)
}

// startStandby restores copies, shows the newest one and watches the primary.
func (a *App) startStandby(ctx context.Context) error {
	a.sessions = &memorySessions{now: a.cfg.Now}
	a.counts = &memory{signer: a.signer}
	a.standbyCtx, a.standbyStop = context.WithCancel(a.ctx)
	root := filepath.Join(a.cfg.StateDir, standbyDir)
	stale, err := filepath.Glob(filepath.Join(root, "view-*"))
	if err != nil {
		return err
	}
	for _, dir := range stale {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove an old copy: %w", err)
		}
	}
	a.replica, err = ha.NewStandby(ha.StandbyOptions{Dir: filepath.Join(root, "copies"), Source: a.cfg.Replica,
		Verify: verifyCopy, Interval: a.cfg.StandbyCycle, Now: a.cfg.Now, Logger: a.log,
		OnChange: func(s ha.StandbyStatus) {
			if s.Stale {
				a.tell(criticalAlert("standby_stale", "The standby hub's copy is stale",
					"The standby hub no longer receives new data from the primary hub."))
			}
		}})
	if err != nil {
		return fmt.Errorf("standby: %w", err)
	}
	if err := a.replica.Cycle(ctx); err != nil {
		a.log.Warn("no copy of the primary's database yet", "error", err)
	}
	if err := a.refreshView(ctx); err != nil {
		return err
	}
	a.wg.Go(func() { a.replica.Run(a.standbyCtx) })
	if p := a.cfg.Peer; p != nil && p.PublicURL != "" {
		a.watcher = ha.NewWatcher(ha.WatchOptions{Contact: contact(p.PublicURL), Agents: agentPoller{a},
			Now: a.cfg.Now, Logger: a.log, OnChange: func(s ha.PrimaryState) {
				if s == ha.PrimaryDead {
					a.tell(criticalAlert("primary_dead", "Primary hub does not respond",
						"The standby hub and most servers have lost the primary hub. The owner can let the standby hub take over."))
				}
			}})
		a.wg.Go(func() { a.watcher.Run(a.standbyCtx) })
	} else {
		a.log.Warn("no peer is configured; a dead primary will not be noticed")
	}
	a.warnOwnerless(ctx)
	a.wg.Go(func() {
		every(a.standbyCtx, a.cfg.StandbyCycle, func() {
			if err := a.refreshView(a.standbyCtx); err != nil && a.standbyCtx.Err() == nil {
				a.log.Error("show the newest copy", "error", err)
			}
		})
	})
	return nil
}

// warnOwnerless says, while there is time to fix it, that nobody could approve
// a takeover. It cannot wait for the readiness page: without an owner's passkey
// nobody can sign in here to read it.
func (a *App) warnOwnerless(ctx context.Context) {
	registry, err := a.signer.Passkeys(ctx)
	if err != nil || slices.ContainsFunc(registry.Passkeys, func(p signer.Passkey) bool { return p.Role == signer.RoleOwner }) {
		return
	}
	a.log.Warn("the standby's signer has no owner passkey; a takeover cannot be approved")
	a.tell(criticalAlert("standby_owner", "Standby hub has no owner passkey",
		"If the primary hub dies, no one can approve a takeover."))
}

// holdView keeps the copy being shown while a takeover waits to be confirmed,
// which the services over the copy remember.
func (a *App) holdView() {
	if a.standbyRole() {
		a.heldUntil.Store(a.cfg.Now().Add(viewHold).UnixNano())
	}
}

// refreshView builds services over the newest copy. It keeps the old ones while
// the primary is away, when agents and the owner need this hub to stay put.
func (a *App) refreshView(ctx context.Context) error {
	if a.ctrl.State().Role != ha.RoleStandby {
		return nil
	}
	status := a.replica.Status()
	if status.CopyPath == "" {
		return nil
	}
	if !a.viewAt.IsZero() {
		if !status.DataAt.After(a.viewData) || a.cfg.Now().Sub(a.viewAt) < a.cfg.StandbyRefresh ||
			a.cfg.Now().UnixNano() < a.heldUntil.Load() ||
			a.watcher != nil && a.watcher.State() != ha.PrimaryUp {
			return nil
		}
	}
	a.views++
	dir := filepath.Join(a.cfg.StateDir, standbyDir, fmt.Sprintf("view-%d", a.views))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	n, err := a.openView(ctx, status.CopyPath, dir)
	if err != nil {
		return errors.Join(err, os.RemoveAll(dir))
	}
	a.viewData, a.viewAt = status.DataAt, a.cfg.Now()
	a.replace(n)
	return nil
}

// openView opens a copy under a name the next restore cannot take away.
func (a *App) openView(ctx context.Context, copyPath, dir string) (*node, error) {
	if err := os.Link(copyPath, filepath.Join(dir, store.CoreFile)); err != nil {
		return nil, fmt.Errorf("take the copy: %w", err)
	}
	st, err := store.OpenReadOnly(ctx, store.Options{Dir: dir, Cipher: a.cipher, Now: a.cfg.Now})
	if err != nil {
		return nil, fmt.Errorf("open the copy: %w", err)
	}
	n, err := a.buildNode(ctx, st, true, dir)
	if err == nil {
		err = a.takeUpTerm(ctx, st)
	}
	if err != nil {
		st.Close()
		return nil, err
	}
	return n, nil
}

// promoter is ha.Promoter. The controller calls it from one takeover at a time.
type promoter struct{ a *App }

// Promote installs the newest copy as this hub's database and builds a
// primary's services over it, which start once the term is committed.
func (p promoter) Promote(ctx context.Context) (ha.TermStore, error) {
	a := p.a
	if err := a.replica.Install(ctx, a.cfg.StateDir); err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, store.Options{Dir: a.cfg.StateDir, Cipher: a.cipher, Now: a.cfg.Now})
	if err != nil {
		a.replica.Resume()
		return nil, fmt.Errorf("open the promoted database: %w", err)
	}
	// Commands the old primary issued after the copy was made must not be
	// repeated.
	err = st.RaiseSequenceFloor(ctx, uint64(a.cfg.Now().UnixMicro()))
	if err == nil {
		var former *wardenv1.TrustedHub
		if former, err = a.peerHub(); err == nil && former != nil {
			err = st.RetargetTrust(ctx, gateway.HubTrustID(former))
		}
	}
	var n *node
	if err == nil {
		n, err = a.buildNode(ctx, st, false, "")
	}
	if err != nil {
		st.Close()
		a.replica.Resume()
		return nil, fmt.Errorf("prepare the promoted database: %w", err)
	}
	a.mu.Lock()
	a.promoted = n
	a.mu.Unlock()
	return st, nil
}

// Abandon implements ha.Promoter.
func (p promoter) Abandon(context.Context) {
	a := p.a
	a.mu.Lock()
	n := a.promoted
	a.promoted = nil
	a.mu.Unlock()
	if n != nil {
		if err := n.close(); err != nil {
			a.log.Error("close the abandoned database", "error", err)
		}
	}
	a.replica.Resume()
}

// takeover is ops.Takeover.
type takeover struct{ a *App }

// Term implements ops.Takeover.
func (t takeover) Term() uint64 { return t.a.ctrl.State().Term }

// How long a takeover request waits for the newest copy, within the API's own
// write timeout, and how long the restore may go on behind it.
const (
	latestWait    = time.Minute
	latestRestore = 2 * time.Minute
)

// Latest implements ops.Takeover: the view being shown may be minutes old, so
// the newest copy is restored and read for who is in it.
func (t takeover) Latest(ctx context.Context) (ops.Latest, error) {
	a := t.a
	var out ops.Latest
	done := make(chan error, 1)
	a.wg.Go(func() {
		ctx, cancel := context.WithTimeout(a.standbyCtx, latestRestore)
		defer cancel()
		done <- a.replica.Cycle(ctx)
	})
	wait := time.NewTimer(latestWait)
	defer wait.Stop()
	a.log.Info("fetching the newest copy before a takeover")
	select {
	case err := <-done:
		if err != nil {
			a.log.Warn("the newest copy could not be fetched", "error", err)
		}
		out.Fetched = err == nil
	case <-wait.C:
		a.log.Warn("the newest copy is taking too long; using the one there is")
	case <-ctx.Done():
		return out, ctx.Err()
	}
	status := a.replica.Status()
	if status.CopyPath == "" {
		return out, errors.New("there is no verified copy")
	}
	dir, err := os.MkdirTemp(filepath.Join(a.cfg.StateDir, standbyDir), "view-latest-*")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	if err := os.Link(status.CopyPath, filepath.Join(dir, store.CoreFile)); err != nil {
		return out, fmt.Errorf("take the copy: %w", err)
	}
	st, err := store.OpenReadOnly(ctx, store.Options{Dir: dir, Cipher: a.cipher, Now: a.cfg.Now})
	if err != nil {
		return out, fmt.Errorf("open the copy: %w", err)
	}
	defer st.Close()
	if out.Servers, err = st.Servers(ctx); err != nil {
		return out, fmt.Errorf("list the servers of the copy: %w", err)
	}
	out.DataAt = status.DataAt
	a.approvedData.Store(status.DataAt.UnixNano())
	return out, nil
}

// TakeOver implements ops.Takeover: it promotes this hub, moves the signed-in
// people over and has the new services deliver the approved commands.
func (t takeover) TakeOver(ctx context.Context, approvedBy, operationID string, signed []*wardenv1.SignedCommand) error {
	a := t.a
	// Once begun, a takeover must not depend on a browser staying connected.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	// Never install less than the person was shown.
	if a.replica.Status().DataAt.UnixNano() < a.approvedData.Load() {
		return errors.New("the newest copy is older than the one approved")
	}
	if err := a.ctrl.TakeOver(ctx, approvedBy); err != nil {
		return err
	}
	a.standbyStop()
	a.mu.Lock()
	n := a.promoted
	a.promoted = nil
	if n != nil {
		n.refs.Add(1)
	}
	a.mu.Unlock()
	if n == nil {
		return errors.New("the hub is shutting down")
	}
	defer n.refs.Done()
	if err := a.sessions.copyTo(ctx, storeSessions{n.store}); err != nil {
		a.log.Warn("some people must sign in again", "error", err)
	}
	a.signIns.promoted(ctx, n.door())
	a.replace(n)
	return n.ops.DeliverTakeover(ctx, approvedBy, operationID, signed)
}

// agentPoller asks through the gateway of the moment.
type agentPoller struct{ a *App }

// PollPrimary implements ha.AgentPoller.
func (p agentPoller) PollPrimary(ctx context.Context) (int, []ha.Observation, error) {
	n := p.a.acquire()
	if n == nil {
		return 0, nil, errors.New("no database yet")
	}
	defer n.refs.Done()
	return n.gw.PollPrimary(ctx)
}

// contact reaches the primary's health check and says who is asking.
func contact(origin string) func(context.Context) error {
	client := &http.Client{Timeout: 5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/healthz", nil)
		if err != nil {
			return err
		}
		req.Header.Set(standbyHeader, "1")
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<10))
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("the primary answered %d", res.StatusCode)
		}
		return nil
	}
}

// noteStandby remembers that the other hub asked, judged by its address alone.
func (a *App) noteStandby(r *http.Request) {
	p := a.cfg.Peer
	if p == nil {
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return
	}
	from, err := netip.ParseAddr(host)
	if err != nil {
		return
	}
	from = from.Unmap()
	if slices.ContainsFunc(a.cfg.TrustedProxies, func(n netip.Prefix) bool { return n.Contains(from) }) {
		chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if from, err = netip.ParseAddr(strings.TrimSpace(chain[len(chain)-1])); err != nil {
			return
		}
	}
	if slices.Contains(p.Addresses, from.Unmap().String()) {
		a.standbySeen.Store(a.cfg.Now().UnixNano())
	}
}

// tell sends an alert through the current services.
func (a *App) tell(v alert.Alert) {
	n := a.acquire()
	if n == nil {
		a.log.Error("alert with nowhere to go", "title", v.Title)
		return
	}
	defer n.refs.Done()
	n.alert(v)
}
