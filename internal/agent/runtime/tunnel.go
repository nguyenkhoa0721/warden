package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

const (
	tunnelChunk = 32 << 10
	maxUsedIDs  = 1024
)

var tunnelID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// tunnels carries approved connections to the sshd of this machine.
type tunnels struct {
	a  *Agent
	wg sync.WaitGroup

	mu     sync.Mutex
	active int
	used   map[string]bool
}

func newTunnels(a *Agent) *tunnels { return &tunnels{a: a, used: map[string]bool{}} }

func (t *tunnels) wait() { t.wg.Wait() }

// reserve allows one connection for each approved ID.
func (t *tunnels) reserve(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.used[id]:
		return errors.New("this tunnel has already been used")
	case t.active >= t.a.t.TunnelMax:
		return errors.New("too many tunnels are open")
	}
	if len(t.used) >= maxUsedIDs {
		// Command sequences stop an old command from being replayed.
		clear(t.used)
	}
	t.used[id] = true
	t.active++
	return nil
}

func (t *tunnels) release() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active--
}

func (a *Agent) openTunnel(ctx context.Context, cmd *wardenv1.OpenSshTunnel, l *link) (err error) {
	id := cmd.GetTunnelId()
	if !tunnelID.MatchString(id) {
		return errors.New("invalid tunnel ID")
	}
	if a.deps.SSHListen == nil {
		return errUnavailable
	}
	listen := a.deps.SSHListen(ctx)
	if len(listen) == 0 {
		return errors.New("sshd is not listening")
	}
	if user := cmd.GetUser(); user != "" {
		if err := a.installPrincipal(user); err != nil {
			return err
		}
	}
	if err := a.tunnels.reserve(id); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			a.tunnels.release()
		}
	}()

	var d net.Dialer
	dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
	defer dcancel()
	conn, err := d.DialContext(dctx, "tcp", dialAddr(listen[0]).String())
	if err != nil {
		return fmt.Errorf("connect to sshd: %w", err)
	}
	transport, err := l.transport()
	if err != nil {
		_ = conn.Close()
		return err
	}
	// The hub may have nothing to say for a while.
	transport.ResponseHeaderTimeout = 0
	// The tunnel outlives the command, so it hangs off the agent.
	tctx, cancel := context.WithTimeout(a.runCtx, a.t.TunnelTotal)
	client := wardenv1connect.NewAgentServiceClient(&http.Client{Transport: transport}, l.url, connect.WithReadMaxBytes(1<<20))
	stream := client.Tunnel(tctx)
	// Cancelling does not reach a request body that is waiting for its next
	// message, so Receive would block until the hub hung up.
	context.AfterFunc(tctx, func() { _ = stream.CloseRequest() })
	opened := time.AfterFunc(15*time.Second, cancel)
	err = stream.Send(&wardenv1.TunnelFrame{TunnelId: id})
	opened.Stop()
	if err != nil {
		cancel()
		_ = conn.Close()
		transport.CloseIdleConnections()
		return fmt.Errorf("open tunnel to the hub: %w", err)
	}
	a.tunnels.wg.Add(1)
	go func() {
		defer a.tunnels.wg.Done()
		defer a.tunnels.release()
		defer transport.CloseIdleConnections()
		defer cancel()
		a.shuttle(tctx, cancel, id, conn, stream)
	}()
	return nil
}

type tunnelStream interface {
	Send(*wardenv1.TunnelFrame) error
	Receive() (*wardenv1.TunnelFrame, error)
	CloseRequest() error
	CloseResponse() error
}

// shuttle copies both ways until either end closes or a limit is reached.
func (a *Agent) shuttle(ctx context.Context, cancel context.CancelFunc, id string, conn net.Conn, stream tunnelStream) {
	start := a.now()
	var toSSHD, fromSSHD atomic.Int64
	var limit atomic.Value // why the agent cut it
	stop := func(why string) {
		limit.CompareAndSwap(nil, why)
		cancel()
	}
	idle := time.AfterFunc(a.t.TunnelIdle, func() { stop("idle") })
	defer idle.Stop()
	// Closing the connection is what unblocks the reads and writes.
	unhook := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer unhook()
	count := func(c *atomic.Int64, n int) bool {
		c.Add(int64(n))
		idle.Reset(a.t.TunnelIdle)
		if toSSHD.Load()+fromSSHD.Load() > a.t.TunnelBytes {
			stop("byte limit")
			return false
		}
		return true
	}

	hubDone := make(chan struct{})
	go func() {
		defer close(hubDone)
		for {
			f, err := stream.Receive()
			if err != nil || f.GetClose() {
				break
			}
			if !count(&toSSHD, len(f.GetData())) {
				break
			}
			_ = conn.SetWriteDeadline(time.Now().Add(a.t.SendTimeout))
			if _, err := conn.Write(f.GetData()); err != nil {
				break
			}
		}
		_ = conn.Close()
	}()

	buf := make([]byte, tunnelChunk)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if !count(&fromSSHD, n) {
				break
			}
			stuck := time.AfterFunc(a.t.SendTimeout, cancel)
			serr := stream.Send(&wardenv1.TunnelFrame{Data: buf[:n]})
			stuck.Stop()
			if serr != nil {
				break
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				_ = stream.Send(&wardenv1.TunnelFrame{Close: true})
			}
			break
		}
	}
	_ = conn.Close()
	_ = stream.CloseRequest()
	select {
	case <-hubDone:
	case <-time.After(2 * time.Second):
	}
	if ctx.Err() == context.DeadlineExceeded {
		limit.CompareAndSwap(nil, "time limit")
	}
	cancel()
	<-hubDone
	_ = stream.CloseResponse()

	why, _ := limit.Load().(string)
	a.Emit(watch.Info(core.EventNote, "terminal", map[string]string{
		"tunnel_id": id, "limit": why,
		"bytes_to_sshd":   strconv.FormatInt(toSSHD.Load(), 10),
		"bytes_from_sshd": strconv.FormatInt(fromSSHD.Load(), 10),
		"seconds":         strconv.FormatInt(int64(a.now().Sub(start).Seconds()), 10),
	}))
}
