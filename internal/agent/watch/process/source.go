package process

import (
	"context"
	"time"

	"warden/internal/agent/watch"
)

// Source reports processes as they call exec. An eBPF program can replace the
// implementations here.
type Source interface {
	// Run sends process IDs until ctx ends. Zero means events were lost and
	// every process should be looked at.
	Run(ctx context.Context, execs chan<- int) error
}

// Poller finds new processes by listing /proc. It misses short-lived ones.
type Poller struct {
	FS    *watch.FS
	Every time.Duration // 5 seconds when zero

	known map[int]uint64
}

// Scan returns the processes that appeared since the last call. The first call
// only takes note of what is running.
func (p *Poller) Scan() ([]int, error) {
	pids, err := p.FS.PIDs()
	if err != nil {
		return nil, err
	}
	now := make(map[int]uint64, len(pids))
	var out []int
	for _, pid := range pids {
		st, err := p.FS.ProcessStat(pid)
		if err != nil {
			continue
		}
		now[pid] = st.StartTicks
		if old, ok := p.known[pid]; p.known != nil && (!ok || old != st.StartTicks) {
			out = append(out, pid)
		}
	}
	p.known = now
	return out, nil
}

// Run implements Source.
func (p *Poller) Run(ctx context.Context, execs chan<- int) error {
	every := p.Every
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		pids, err := p.Scan()
		if err != nil {
			return err
		}
		for _, pid := range pids {
			select {
			case execs <- pid:
			case <-ctx.Done():
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
