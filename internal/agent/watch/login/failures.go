package login

import (
	"container/heap"
	"strconv"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

// AttrRecentFailures on a successful login is how many attempts from the same
// source failed in the last ten minutes. It is absent when there were none.
const AttrRecentFailures = "recent_failures"

const (
	maxSources = 10000
	maxPending = 4096
	slot       = 30 * time.Second
	slots      = 21 // ten minutes, plus the slot in progress
)

// attempts are the recent failures of one source.
type attempts struct {
	addr   string
	head   int64 // newest slot holding a failure
	counts [slots]uint32
	total  uint64
	index  int
}

func (s *attempts) add(at int64) {
	if at > s.head {
		for i := max(s.head+1, at-slots+1); i <= at; i++ {
			s.counts[i%slots] = 0
		}
		s.head = at
	}
	if s.head-at < slots {
		s.counts[at%slots]++
	}
}

func (s *attempts) within(now int64) (n uint64) {
	for i := max(now-slots+1, s.head-slots+1); i <= s.head; i++ {
		n += uint64(s.counts[i%slots])
	}
	return n
}

// sourceHeap has the source to give up first at the top: the one with the
// fewest failures, and among those the longest quiet.
type sourceHeap []*attempts

func (h sourceHeap) Len() int { return len(h) }
func (h sourceHeap) Less(i, j int) bool {
	return h[i].total < h[j].total || h[i].total == h[j].total && h[i].head < h[j].head
}
func (h sourceHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *sourceHeap) Push(x any) {
	s := x.(*attempts)
	s.index = len(*h)
	*h = append(*h, s)
}
func (h *sourceHeap) Pop() any {
	old := *h
	s := old[len(old)-1]
	*h = old[:len(old)-1]
	return s
}

// Failures counts failed attempts per source. It has to see events before
// anything limits their rate, or a flood would hide the attempts from the hub.
type Failures struct {
	Now func() time.Time

	mu      sync.Mutex
	sources map[string]*attempts
	order   sourceHeap
	swept   int64
	// Connections whose "Invalid user" line was counted and whose first
	// "Failed" line, the same attempt, is still to come.
	pending map[string]bool
}

// Annotate counts the failures passing to next and adds the count to successes.
func (f *Failures) Annotate(next watch.Emit) watch.Emit {
	return func(ev *wardenv1.Event) {
		f.observe(ev)
		next(ev)
	}
}

func (f *Failures) observe(ev *wardenv1.Event) {
	addr := ev.Attributes[core.AttrSourceIP]
	if addr == "" || ev.Kind != core.EventLoginFailed && ev.Kind != core.EventLoginSucceeded {
		return
	}
	at := f.Now()
	if ev.At != nil {
		at = ev.At.AsTime()
	}
	now := at.UnixNano() / int64(slot)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sources == nil {
		f.sources, f.pending = map[string]*attempts{}, map[string]bool{}
	}
	f.sweep(now)
	s := f.sources[addr]
	if ev.Kind == core.EventLoginSucceeded {
		if s != nil {
			if n := s.within(now); n > 0 {
				ev.Attributes[AttrRecentFailures] = strconv.FormatUint(n, 10)
			}
		}
		return
	}
	if ev.Attributes["invalid_user"] == "true" {
		connection := ev.Attributes[core.AttrPID] + " " + addr
		switch {
		case ev.Attributes[core.AttrMethod] == "": // "Invalid user"
			if len(f.pending) >= maxPending {
				clear(f.pending)
			}
			f.pending[connection] = true
		case f.pending[connection]:
			delete(f.pending, connection)
			return
		}
	}
	if s == nil {
		if len(f.sources) >= maxSources {
			delete(f.sources, heap.Pop(&f.order).(*attempts).addr)
		}
		s = &attempts{addr: addr, head: now}
		f.sources[addr] = s
		heap.Push(&f.order, s)
	}
	s.add(now)
	s.total = s.within(s.head)
	heap.Fix(&f.order, s.index)
}

// sweep forgets expired failures once per slot, so that old counts neither
// linger nor protect a source from eviction.
func (f *Failures) sweep(now int64) {
	if now <= f.swept {
		return
	}
	f.swept = now
	kept := f.order[:0]
	for _, s := range f.order {
		if s.total = s.within(now); s.total == 0 {
			delete(f.sources, s.addr)
			continue
		}
		s.index = len(kept)
		kept = append(kept, s)
	}
	clear(f.order[len(kept):])
	f.order = kept
	heap.Init(&f.order)
}
