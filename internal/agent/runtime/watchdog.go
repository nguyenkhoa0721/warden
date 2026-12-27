package runtime

import (
	"context"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// sdNotify tells systemd something over the notification socket. Without one
// it does nothing.
func sdNotify(socket, state string) error {
	if socket == "" {
		return nil
	}
	if socket[0] == '@' {
		socket = "\x00" + socket[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}

// WatchdogInterval is how often to report to systemd, from the variables it
// sets, or 0 without a watchdog.
func WatchdogInterval(getenv func(string) string) time.Duration {
	usec, err := strconv.ParseInt(getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || usec <= 0 {
		return 0
	}
	if pid := getenv("WATCHDOG_PID"); pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return 0
	}
	return max(time.Duration(usec)*time.Microsecond/3, time.Second)
}

// pulse holds, for every loop that matters, the time by which it must report
// again. The watchdog is fed only while none is overdue.
type pulse struct {
	now func() time.Time

	mu  sync.Mutex
	due map[string]time.Time
}

func newPulse(now func() time.Time) *pulse {
	return &pulse{now: now, due: map[string]time.Time{}}
}

func (p *pulse) beat(name string, within time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.due[name] = p.now().Add(within)
}

func (p *pulse) stalled() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for name, t := range p.due {
		if now.After(t) {
			return name
		}
	}
	return ""
}

func (p *pulse) feed(ctx context.Context, socket string, every time.Duration, stalled func(string)) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if name := p.stalled(); name != "" {
				stalled(name)
				continue
			}
			_ = sdNotify(socket, "WATCHDOG=1")
		}
	}
}
