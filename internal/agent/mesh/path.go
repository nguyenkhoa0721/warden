package mesh

import "time"

const (
	failuresToSwitch = 3
	returnAfter      = 5 * time.Minute
	staleAfter       = time.Minute
)

// selector picks one path out of an ordered list, best first. It does no I/O.
type selector struct {
	paths  []pathState
	active int
}

type pathState struct {
	present bool // an address is known
	fails   int  // consecutive
	okSince time.Time
	lastOK  time.Time
	rtt     time.Duration
}

func (s *selector) healthy(i int, now time.Time) bool {
	p := s.paths[i]
	return p.present && p.fails == 0 && !p.okSince.IsZero() && now.Sub(p.lastOK) <= staleAfter
}

func (s *selector) result(i int, ok bool, rtt time.Duration, now time.Time) {
	p := &s.paths[i]
	if !ok {
		p.fails++
		p.okSince = time.Time{}
		return
	}
	// A path nobody probed for a while has not been proven healthy meanwhile.
	if p.okSince.IsZero() || now.Sub(p.lastOK) > staleAfter {
		p.okSince = now
	}
	p.fails, p.lastOK, p.rtt = 0, now, rtt
}

// next returns the path that should be used now. It leaves a path only for one
// that is proven to work, so a dead peer causes no switching at all.
func (s *selector) next(now time.Time) int {
	if len(s.paths) == 0 {
		return 0
	}
	cur := s.paths[s.active]
	if !cur.present || cur.fails >= failuresToSwitch {
		for i := range s.paths {
			if i != s.active && s.healthy(i, now) {
				return i
			}
		}
		if !cur.present {
			for i := range s.paths {
				if s.paths[i].present {
					return i
				}
			}
		}
		return s.active
	}
	for i := 0; i < s.active; i++ {
		if s.healthy(i, now) && now.Sub(s.paths[i].okSince) >= returnAfter {
			return i
		}
	}
	return s.active
}

// use makes i the active path. Moving down the order restarts the clock of the
// better paths, so that they must prove themselves again before a return.
func (s *selector) use(i int, now time.Time) {
	if i > s.active {
		for j := 0; j < i; j++ {
			if !s.paths[j].okSince.IsZero() {
				s.paths[j].okSince = now
			}
		}
	}
	s.active = i
}
