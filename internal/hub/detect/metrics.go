package detect

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// Metric alert kinds.
const (
	AlertDisk     = "disk_high"
	AlertDiskFull = "disk_full_predicted"
	AlertMemory   = "memory_high"
	AlertInodes   = "inodes_high"
	AlertOffline  = "server_offline"
	AlertUnusual  = "unusual" // away from the server's own habit
)

const (
	offlineAfter     = time.Minute
	maxSampleGap     = 2 * time.Minute
	deviationHold    = 10 * time.Minute
	recoveryHold     = 5 * time.Minute
	baselineDays     = 14
	baselineMinDays  = 7
	trendStep        = 5 * time.Minute
	trendPoints      = 72 // six hours
	trendMinPoints   = 13 // one hour
	maxMounts        = 32
	maxMonitored     = 1000
	maxSamplesByHour = 240
)

// Disk is the use of one mount. A filesystem without inodes reports 0.
type Disk struct {
	Mount         string
	UsedPercent   float64
	InodesPercent float64
}

// Sample is one measurement of a server. Network values are bytes per second.
type Sample struct {
	At                              time.Time
	CPUPercent, MemoryPercent       float64
	NetRxBytesPerSecond, NetTxBytes float64
	Disks                           []Disk
	// Limits are the server's thresholds at this moment.
	Limits Thresholds
}

// Alert is a change of state: it fired, or it recovered.
type Alert struct {
	ServerID string
	ID       string // stable for the same server and subject
	Kind     string
	Subject  string // mount or metric
	Severity wardenv1.Severity
	Firing   bool
	Title    string
	At       time.Time
	Value    float64
}

// condition is an alert with hysteresis: it needs the breach to last before
// firing and the recovery to last before clearing.
type condition struct {
	firing      bool
	since, last time.Time
}

// update reports whether the condition changed state. breach applies while
// quiet and recovered while firing; the gap between their thresholds keeps the
// alert from flapping.
func (c *condition) update(at time.Time, breach, recovered bool, hold, clearHold time.Duration) bool {
	wanted, need := breach, hold
	if c.firing {
		wanted, need = recovered, clearHold
	}
	// Missing data cannot prove that something lasted.
	if at.Sub(c.last) > maxSampleGap {
		c.since = time.Time{}
	}
	c.last = at
	if !wanted {
		c.since = time.Time{}
		return false
	}
	if c.since.IsZero() {
		c.since = at
	}
	if at.Sub(c.since) < need {
		return false
	}
	c.firing, c.since = !c.firing, time.Time{}
	return true
}

type daily struct {
	day   int64
	value float64
}

// habit is a metric's history by hour of day: one median per hour per day.
type habit struct {
	hours   [24][baselineDays]daily
	current int64 // hours since the epoch
	values  []float64
}

func (h *habit) add(at time.Time, v float64) {
	hour := at.Unix() / 3600
	if hour < h.current {
		return
	}
	if hour != h.current {
		h.flush()
		h.current = hour
	}
	if len(h.values) < maxSamplesByHour {
		h.values = append(h.values, v)
	}
}

func (h *habit) flush() {
	if len(h.values) == 0 {
		return
	}
	day := h.current / 24
	h.hours[h.current%24][day%baselineDays] = daily{day, median(h.values)}
	h.values = h.values[:0]
}

// baseline is the median of the same hour over the previous 14 days, once 7 of
// them have data.
func (h *habit) baseline(at time.Time) (float64, bool) {
	hour := at.Unix() / 3600
	day := hour / 24
	var past []float64
	for _, d := range h.hours[hour%24] {
		if d.day > 0 && d.day < day && day-d.day <= baselineDays {
			past = append(past, d.value)
		}
	}
	if len(past) < baselineMinDays {
		return 0, false
	}
	return median(past), true
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	n := len(s)
	return (s[(n-1)/2] + s[n/2]) / 2
}

type point struct {
	at time.Time
	v  float64
}

type mount struct {
	high, full, inodes condition
	trend              []point
}

// hoursLeft fits a line to the trend and returns when it reaches 100 percent.
func (m *mount) hoursLeft() (float64, bool) {
	if len(m.trend) < trendMinPoints {
		return 0, false
	}
	var sx, sy, sxx, sxy float64
	for _, p := range m.trend {
		x, y := p.at.Sub(m.trend[0].at).Hours(), p.v
		sx, sy, sxx, sxy = sx+x, sy+y, sxx+x*x, sxy+x*y
	}
	n := float64(len(m.trend))
	den := n*sxx - sx*sx
	if den <= 0 {
		return 0, false
	}
	slope := (n*sxy - sx*sy) / den
	if slope <= 0.01 {
		return math.Inf(1), true
	}
	return (100 - m.trend[len(m.trend)-1].v) / slope, true
}

type metric struct {
	name          string
	habit         habit
	unusual       condition
	delta, factor float64 // how far from the median counts
}

type monitored struct {
	lastSeen, lastSample time.Time
	offline              bool
	memory               condition
	metrics              [4]metric
	mounts               map[string]*mount
}

// Monitor watches metrics for SPEC 5.2. It is safe for concurrent use.
type Monitor struct {
	mu      sync.Mutex
	now     func() time.Time
	servers map[string]*monitored
}

// NewMonitor returns an empty monitor.
func NewMonitor(now func() time.Time) *Monitor {
	return &Monitor{now: now, servers: map[string]*monitored{}}
}

func (m *Monitor) server(id string) *monitored {
	s := m.servers[id]
	if s == nil && len(m.servers) < maxMonitored {
		s = &monitored{
			mounts: map[string]*mount{},
			metrics: [4]metric{
				{name: "cpu", delta: 30},
				{name: "memory", delta: 20},
				{name: "net_rx", delta: 1 << 20, factor: 3},
				{name: "net_tx", delta: 1 << 20, factor: 3},
			},
		}
		m.servers[id] = s
	}
	return s
}

// Seed loads stored history, oldest first, so a restart keeps the baseline.
// metric is "cpu", "memory", "net_rx" or "net_tx".
func (m *Monitor) Seed(serverID, metricName string, at time.Time, value float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.server(serverID); s != nil && finite(value) {
		for i := range s.metrics {
			if s.metrics[i].name == metricName {
				s.metrics[i].habit.add(at, value)
			}
		}
	}
}

// Expect counts a server as seen now unless it was heard from already, so that
// one that died while the hub was away is still noticed.
func (m *Monitor) Expect(serverID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.server(serverID); s != nil && s.lastSeen.IsZero() {
		s.lastSeen = m.now()
	}
}

// Forget drops a removed server.
func (m *Monitor) Forget(serverID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.servers, serverID)
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }

func alert(serverID, kind, subject string, firing bool, at time.Time, value float64, title string) Alert {
	// A server that is gone is the one metric alert that may wake someone: a
	// channel set to "critical" receives it, and not a filling disk.
	severity := low
	switch kind {
	case AlertOffline:
		severity = critical
	case AlertDisk, AlertDiskFull, AlertInodes, AlertMemory:
		severity = high
	}
	if !firing {
		title = "Resolved: " + title
	}
	return Alert{serverID, kind + ":" + serverID + ":" + subject, kind, subject, severity, firing, title, at, value}
}

// Heartbeat records that a server is connected.
func (m *Monitor) Heartbeat(serverID string) []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.server(serverID)
	if s == nil {
		return nil
	}
	s.lastSeen = m.now()
	if !s.offline {
		return nil
	}
	s.offline = false
	return []Alert{alert(serverID, AlertOffline, "", false, s.lastSeen, 0, "Server is offline")}
}

// CheckOffline is called periodically and reports servers that went silent.
func (m *Monitor) CheckOffline() []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var out []Alert
	for id, s := range m.servers {
		if !s.offline && !s.lastSeen.IsZero() && now.Sub(s.lastSeen) > offlineAfter {
			s.offline = true
			out = append(out, alert(id, AlertOffline, "", true, now, 0, "Server is offline"))
		}
	}
	slices.SortFunc(out, func(a, b Alert) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Observe judges one sample. Samples older than the last one, or from the
// future, are ignored.
func (m *Monitor) Observe(serverID string, x Sample) []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.server(serverID)
	if s == nil || !x.At.After(s.lastSample) || x.At.After(m.now().Add(maxClockSkew)) {
		return nil
	}
	s.lastSample = x.At
	var out []Alert
	emit := func(kind, subject string, c *condition, value float64, format string, args ...any) {
		out = append(out, alert(serverID, kind, subject, c.firing, x.At, value, fmt.Sprintf(format, args...)))
	}

	// Recovery sits a few points below the threshold, so that a value on the
	// line does not flap.
	limits := x.Limits.filled()
	ram, disk, inode := float64(limits.Memory), float64(limits.Disk), float64(limits.Inode)
	if v := x.MemoryPercent; finite(v) && s.memory.update(x.At, v > ram, v < ram-5, 10*time.Minute, recoveryHold) {
		emit(AlertMemory, "", &s.memory, v, "RAM above %d%% for 10 minutes (%.0f%%)", limits.Memory, v)
	}

	for _, d := range x.Disks {
		mnt := s.mounts[d.Mount]
		if mnt == nil {
			if len(s.mounts) >= maxMounts || len(d.Mount) > 256 {
				continue
			}
			mnt = &mount{}
			s.mounts[d.Mount] = mnt
		}
		if n := d.InodesPercent; finite(n) && mnt.inodes.update(x.At, n > inode, n < inode-2, 0, 0) {
			emit(AlertInodes, d.Mount, &mnt.inodes, n, "Disk %s has used %.0f%% of its inodes", quote(d.Mount), n)
		}
		v := d.UsedPercent
		if !finite(v) {
			continue
		}
		if mnt.high.update(x.At, v > disk, v < disk-2, 0, 0) {
			emit(AlertDisk, d.Mount, &mnt.high, v, "Disk %s is %.0f%% used", quote(d.Mount), v)
		}
		if n := len(mnt.trend); n == 0 || x.At.Sub(mnt.trend[n-1].at) >= trendStep {
			// A gap makes the old slope meaningless.
			if n > 0 && x.At.Sub(mnt.trend[n-1].at) > time.Hour {
				mnt.trend = mnt.trend[:0]
			}
			mnt.trend = append(mnt.trend, point{x.At, v})
			if len(mnt.trend) > trendPoints {
				mnt.trend = mnt.trend[1:]
			}
			if left, ok := mnt.hoursLeft(); ok {
				// The trend is only looked at every step, so no sample gap
				// applies here.
				mnt.full.last = x.At
				if mnt.full.update(x.At, left < 24, left > 36, 0, 0) {
					emit(AlertDiskFull, d.Mount, &mnt.full, v, "Disk %s is expected to fill within 24 hours", quote(d.Mount))
				}
			}
		}
	}

	values := [4]float64{x.CPUPercent, x.MemoryPercent, x.NetRxBytesPerSecond, x.NetTxBytes}
	for i := range s.metrics {
		mt, v := &s.metrics[i], values[i]
		if !finite(v) {
			continue
		}
		mt.habit.add(x.At, v)
		usual, ok := mt.habit.baseline(x.At)
		if !ok {
			continue
		}
		diff := math.Abs(v - usual)
		breach, recovered := diff > mt.delta, diff < mt.delta/2
		if mt.factor > 0 { // traffic: only surges matter
			breach = v > usual*mt.factor && v-usual > mt.delta
			recovered = v < usual*(mt.factor-1) || v-usual < mt.delta/2
		}
		if mt.unusual.update(x.At, breach, recovered, deviationHold+time.Nanosecond, recoveryHold) {
			emit(AlertUnusual, mt.name, &mt.unusual, v, "%s is far from the same hour on other days", metricLabel(mt.name))
		}
	}
	return out
}

// metricLabel names a metric in an alert title.
func metricLabel(name string) string {
	switch name {
	case "cpu":
		return "CPU"
	case "memory":
		return "RAM"
	case "net_rx":
		return "Network in"
	}
	return "Network out"
}
