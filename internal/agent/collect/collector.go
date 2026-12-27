// Package collect reads host, container and process metrics, facts about the
// host, and listening ports.
//
// CPU percentages of the host are of the whole machine (0 to 100). Those of
// containers and processes are of one core, as top and docker stats show them.
package collect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/dockerapi"
)

const (
	// Interval is how often Run samples the host.
	Interval = 15 * time.Second
	// TopProcesses is how many processes a detailed sample carries.
	TopProcesses = 20

	maxProcesses = 32768
	maxDisks     = 32
	sectorBytes  = 512
)

// Docker is what the collector needs from the Docker daemon.
type Docker interface {
	Containers(ctx context.Context) ([]dockerapi.Container, error)
	Stats(ctx context.Context, id string) (dockerapi.Stats, error)
}

// Options configure a Collector. Only Root is commonly changed, by tests.
type Options struct {
	Root       string // "/" when empty
	Docker     Docker // nil when the host is not to be asked for containers
	Statfs     func(path string) (FSStat, error)
	Interfaces func() ([]Interface, error)
	Now        func() time.Time
	PageSize   int
	Log        *slog.Logger
}

// Collector samples one host. It remembers the previous reading to turn
// counters into rates, so the first sample has no rates. It is safe for
// concurrent use.
type Collector struct {
	opt Options

	mu    sync.Mutex
	r     reader
	host  hostCounters
	procs map[int]procTimes
	// detailAt is when processes and containers were last read.
	detailAt   time.Time
	containers map[string]containerState
}

type hostCounters struct {
	at                    time.Time
	total, idle, steal    uint64
	diskRead, diskWritten uint64
	netRx, netTx          uint64
}

type procTimes struct {
	start, ticks uint64
}

type containerState struct {
	pid        int
	cgroup     string
	cpuNanos   uint64
	at         time.Time
	haveSample bool
}

// New returns a collector.
func New(opt Options) *Collector {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Statfs == nil {
		opt.Statfs = statfs
	}
	if opt.Interfaces == nil {
		opt.Interfaces = systemInterfaces
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.PageSize == 0 {
		opt.PageSize = os.Getpagesize()
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	return &Collector{opt: opt, procs: map[int]procTimes{}, containers: map[string]containerState{}}
}

// Run samples every Interval, with containers and processes every second
// time, and hands each sample to emit until ctx ends.
func (c *Collector) Run(ctx context.Context, emit func(*wardenv1.MetricsSample)) {
	tick := time.NewTicker(Interval)
	defer tick.Stop()
	for detail := true; ; detail = !detail {
		s, err := c.Sample(ctx, detail)
		if err != nil {
			c.opt.Log.Warn("collect metrics", "error", err)
		}
		if s != nil && ctx.Err() == nil {
			emit(s)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Sample reads the host, and with detail its containers and busiest processes.
// Parts that cannot be read are left empty and reported in the error; the
// sample is still usable.
func (c *Collector) Sample(ctx context.Context, detail bool) (*wardenv1.MetricsSample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opt.Now()
	s := &wardenv1.MetricsSample{At: timestamppb.New(now)}
	errs := []error{c.sampleHost(now, s), c.sampleDisks(s)}
	if detail {
		var elapsed time.Duration
		if !c.detailAt.IsZero() {
			elapsed = now.Sub(c.detailAt)
		}
		errs = append(errs, c.sampleProcesses(elapsed, s))
		errs = append(errs, c.sampleContainers(ctx, now, s))
		c.detailAt = now
	}
	return s, errors.Join(errs...)
}

func (c *Collector) read(path string) ([]byte, error) {
	return c.r.read(rooted(c.opt.Root, path), 1<<20)
}

func (c *Collector) sampleHost(now time.Time, s *wardenv1.MetricsSample) error {
	var errs []error
	cur := hostCounters{at: now}

	if data, err := c.read("proc/stat"); err != nil {
		errs = append(errs, err)
	} else {
		line, _, _ := strings.Cut(string(data), "\n")
		f := strings.Fields(line)
		// user nice system idle iowait irq softirq steal; guest time is
		// already part of user.
		for i := 1; i < len(f) && i <= 8; i++ {
			v, _ := strconv.ParseUint(f[i], 10, 64)
			cur.total += v
			switch i {
			case 4, 5:
				cur.idle += v
			case 8:
				cur.steal = v
			}
		}
	}
	if data, err := c.read("proc/loadavg"); err != nil {
		errs = append(errs, err)
	} else if f := strings.Fields(string(data)); len(f) > 0 {
		load, _ := strconv.ParseFloat(f[0], 32)
		s.Load1 = float32(load)
	}
	if mem, err := c.memory(); err != nil {
		errs = append(errs, err)
	} else {
		s.MemoryTotalBytes = mem["MemTotal"]
		s.MemoryUsedBytes = sub(mem["MemTotal"], mem["MemAvailable"])
		s.SwapUsedBytes = sub(mem["SwapTotal"], mem["SwapFree"])
	}
	if data, err := c.read("proc/diskstats"); err != nil {
		errs = append(errs, err)
	} else {
		for line := range strings.Lines(string(data)) {
			f := strings.Fields(line)
			if len(f) < 10 || !c.physicalDisk(f[2]) {
				continue
			}
			read, _ := strconv.ParseUint(f[5], 10, 64)
			written, _ := strconv.ParseUint(f[9], 10, 64)
			cur.diskRead += read * sectorBytes
			cur.diskWritten += written * sectorBytes
		}
	}
	if data, err := c.read("proc/net/dev"); err != nil {
		errs = append(errs, err)
	} else {
		for line := range strings.Lines(string(data)) {
			name, rest, ok := strings.Cut(line, ":")
			f := strings.Fields(rest)
			if !ok || len(f) < 9 || virtualInterface(strings.TrimSpace(name)) {
				continue
			}
			rx, _ := strconv.ParseUint(f[0], 10, 64)
			tx, _ := strconv.ParseUint(f[8], 10, 64)
			cur.netRx += rx
			cur.netTx += tx
		}
	}

	prev := c.host
	c.host = cur
	if seconds := cur.at.Sub(prev.at).Seconds(); !prev.at.IsZero() && seconds > 0 {
		if total := sub(cur.total, prev.total); total > 0 {
			s.CpuPercent = percent(sub(total, sub(cur.idle, prev.idle)), total)
			s.CpuStealPercent = percent(sub(cur.steal, prev.steal), total)
		}
		rate := func(cur, prev uint64) uint64 { return uint64(float64(sub(cur, prev)) / seconds) }
		s.DiskReadBytesPerSecond = rate(cur.diskRead, prev.diskRead)
		s.DiskWriteBytesPerSecond = rate(cur.diskWritten, prev.diskWritten)
		s.NetRxBytesPerSecond = rate(cur.netRx, prev.netRx)
		s.NetTxBytesPerSecond = rate(cur.netTx, prev.netTx)
	}
	return errors.Join(errs...)
}

func (c *Collector) memory() (map[string]uint64, error) {
	data, err := c.read("proc/meminfo")
	if err != nil {
		return nil, err
	}
	m := make(map[string]uint64, 8)
	for line := range strings.Lines(string(data)) {
		name, rest, _ := strings.Cut(line, ":")
		switch name {
		case "MemTotal", "MemAvailable", "SwapTotal", "SwapFree":
			if f := strings.Fields(rest); len(f) > 0 {
				v, _ := strconv.ParseUint(f[0], 10, 64)
				m[name] = v * 1024
			}
		}
	}
	return m, nil
}

// physicalDisk leaves out partitions and devices stacked on other devices,
// which would count the same bytes twice.
func (c *Collector) physicalDisk(name string) bool {
	for _, p := range []string{"loop", "ram", "dm-", "md", "zram", "sr", "fd", "nbd"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	// Only whole disks have an entry in /sys/block.
	_, err := os.Stat(rooted(c.opt.Root, "sys/block/"+strings.ReplaceAll(name, "/", "!")))
	return err == nil
}

// virtualInterface reports interfaces whose traffic is internal to the host or
// is counted again on a physical interface.
func virtualInterface(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range []string{"docker", "br-", "veth", "virbr", "wg", "tun", "tap", "tailscale"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Network and pseudo file systems are left out: the first can hang statfs, the
// second have no size worth watching.
var diskTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
	"zfs": true, "f2fs": true, "vfat": true, "exfat": true, "ntfs": true,
	"ntfs3": true, "jfs": true, "reiserfs": true, "bcachefs": true,
}

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func (c *Collector) sampleDisks(s *wardenv1.MetricsSample) error {
	// PID 1 sees the host's mounts; the agent's own namespace may not.
	data, err := c.read("proc/1/mounts")
	if err != nil {
		if data, err = c.read("proc/mounts"); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 3 || !diskTypes[f[2]] || seen[f[0]] {
			continue
		}
		mount := mountEscapes.Replace(f[1])
		if hidden(mount) {
			continue
		}
		st, err := c.opt.Statfs(rooted(c.opt.Root, strings.TrimPrefix(mount, "/")))
		if err != nil || st.Blocks == 0 {
			continue
		}
		seen[f[0]] = true
		used := sub(st.Blocks, st.BlocksFree)
		d := &wardenv1.DiskUsage{
			Mount:     strings.ToValidUTF8(mount, "?"),
			UsedBytes: used * st.BlockSize,
			// As df does: blocks reserved for root are not capacity.
			TotalBytes: (used + st.BlocksAv) * st.BlockSize,
		}
		if st.Files > 0 {
			d.InodesUsedPercent = percent(sub(st.Files, st.FilesFree), st.Files)
		}
		s.Disks = append(s.Disks, d)
		if len(s.Disks) == maxDisks {
			break
		}
	}
	return nil
}

func hidden(mount string) bool {
	for _, p := range []string{"/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/kubelet", "/snap", "/proc", "/sys", "/dev", "/run"} {
		if mount == p || strings.HasPrefix(mount, p+"/") {
			return true
		}
	}
	return false
}

type process struct {
	stat ProcStat
	cpu  float32
}

func (c *Collector) sampleProcesses(elapsed time.Duration, s *wardenv1.MetricsSample) error {
	list, err := pids(rooted(c.opt.Root, "proc"))
	if err != nil {
		return fmt.Errorf("list processes: %w", err)
	}
	if len(list) > maxProcesses {
		list = list[:maxProcesses]
	}
	all := make([]process, 0, len(list))
	next := make(map[int]procTimes, len(list))
	path := []byte(rooted(c.opt.Root, "proc/"))
	for _, pid := range list {
		p := strconv.AppendInt(path, int64(pid), 10)
		data, err := c.r.read(string(append(p, "/stat"...)), 4096)
		if err != nil {
			continue // it ended
		}
		st, err := ParseStat(data)
		if err != nil || st.Flags&PFKthread != 0 {
			continue
		}
		ticks := st.UTime + st.STime
		next[pid] = procTimes{start: st.StartTicks, ticks: ticks}
		pr := process{stat: st}
		if prev, ok := c.procs[pid]; ok && prev.start == st.StartTicks && elapsed > 0 {
			pr.cpu = float32(float64(sub(ticks, prev.ticks)) / ClockTicks / elapsed.Seconds() * 100)
		}
		all = append(all, pr)
	}
	c.procs = next

	users := c.users()
	for _, p := range top(all, TopProcesses) {
		dir := "proc/" + strconv.Itoa(p.stat.PID) + "/"
		sample := &wardenv1.ProcessSample{
			Pid:            uint32(p.stat.PID),
			Name:           finish(p.stat.Comm),
			CpuPercent:     p.cpu,
			MemoryBytes:    p.stat.RSSPages * uint64(c.opt.PageSize),
			StartTimeTicks: p.stat.StartTicks,
		}
		if data, err := c.r.read(rooted(c.opt.Root, dir+"cmdline"), maxLineBytes); err == nil {
			sample.Command = RedactArgs(CmdlineArgs(data))
		}
		if data, err := c.r.read(rooted(c.opt.Root, dir+"status"), 8192); err == nil {
			if uid, ok := statusUID(string(data)); ok {
				if sample.User = users[uid]; sample.User == "" {
					sample.User = uid
				}
			}
		}
		s.TopProcesses = append(s.TopProcesses, sample)
	}
	return nil
}

// top picks alternately from the busiest and the largest, so that neither an
// idle memory hog nor a small busy loop is missed.
func top(all []process, n int) []process {
	byCPU := slices.Clone(all)
	slices.SortStableFunc(byCPU, func(a, b process) int { return compareDesc(a.cpu, b.cpu) })
	byMemory := all
	slices.SortStableFunc(byMemory, func(a, b process) int { return compareDesc(a.stat.RSSPages, b.stat.RSSPages) })
	out := make([]process, 0, n)
	taken := make(map[int]bool, n)
	for i := 0; i < len(all) && len(out) < n; i++ {
		for _, p := range []process{byCPU[i], byMemory[i]} {
			if !taken[p.stat.PID] && len(out) < n {
				taken[p.stat.PID] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func compareDesc[T float32 | uint64](a, b T) int {
	switch {
	case a > b:
		return -1
	case a < b:
		return 1
	}
	return 0
}

func statusUID(status string) (string, bool) {
	for line := range strings.Lines(status) {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			// The effective UID is what the process can do.
			if f := strings.Fields(rest); len(f) > 1 {
				return f[1], true
			}
		}
	}
	return "", false
}

// users maps UIDs to names from /etc/passwd.
func (c *Collector) users() map[string]string {
	m := map[string]string{}
	data, err := c.read("etc/passwd")
	if err != nil {
		return m
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Split(line, ":")
		if len(f) > 2 && m[f[2]] == "" && len(m) < 4096 {
			m[f[2]] = finish(strings.Clone(f[0]))
		}
	}
	return m
}

func (c *Collector) sampleContainers(ctx context.Context, now time.Time, s *wardenv1.MetricsSample) error {
	if c.opt.Docker == nil {
		return nil
	}
	list, err := c.opt.Docker.Containers(ctx)
	if errors.Is(err, dockerapi.ErrUnavailable) {
		return nil
	}
	if err != nil {
		return err
	}
	next := make(map[string]containerState, len(list))
	for _, ct := range list {
		out := &wardenv1.ContainerSample{
			Id: ct.ID, Name: finish(ct.Name), Image: finish(ct.Image), State: finish(ct.State),
			RestartCount: uint32(max(ct.RestartCount, 0)),
		}
		s.Containers = append(s.Containers, out)
		if ct.PID <= 0 || (ct.State != "running" && ct.State != "paused") {
			continue
		}
		prev := c.containers[ct.ID]
		cur := containerState{pid: ct.PID, cgroup: prev.cgroup, at: now, haveSample: true}
		if prev.pid != ct.PID || cur.cgroup == "" {
			cur.cgroup = CgroupOf(c.opt.Root, ct.PID)
			prev.haveSample = false
		}
		var ok bool
		cur.cpuNanos, out.MemoryBytes, ok = c.cgroupUsage(ct.ID, cur.cgroup)
		if !ok {
			st, err := c.opt.Docker.Stats(ctx, ct.ID)
			if err != nil {
				continue
			}
			cur.cpuNanos, out.MemoryBytes = st.CPUTotalNanos, st.MemoryBytes
		}
		if elapsed := now.Sub(prev.at); prev.haveSample && elapsed > 0 {
			out.CpuPercent = float32(float64(sub(cur.cpuNanos, prev.cpuNanos)) / float64(elapsed) * 100)
		}
		next[ct.ID] = cur
	}
	c.containers = next
	return nil
}

// cgroupUsage reads a container's cgroup v2 files, which costs far less than
// asking Docker for statistics.
func (c *Collector) cgroupUsage(id, cgroup string) (cpuNanos, memory uint64, ok bool) {
	// The PID may have been reused: only trust a cgroup that names the
	// container.
	if ContainerIDFromCgroup(cgroup) != id {
		return 0, 0, false
	}
	dir := "sys/fs/cgroup" + cgroup + "/"
	data, err := c.read(dir + "cpu.stat")
	if err != nil {
		return 0, 0, false
	}
	cpu, ok := statValue(string(data), "usage_usec")
	if !ok {
		return 0, 0, false
	}
	data, err = c.read(dir + "memory.current")
	if err != nil {
		return 0, 0, false
	}
	memory = parseUint(data)
	if data, err = c.read(dir + "memory.stat"); err == nil {
		if cache, ok := statValue(string(data), "inactive_file"); ok && cache < memory {
			memory -= cache
		}
	}
	return cpu * 1000, memory, true
}

func statValue(data, key string) (uint64, bool) {
	for line := range strings.Lines(data) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == key {
			v, err := strconv.ParseUint(f[1], 10, 64)
			return v, err == nil
		}
	}
	return 0, false
}

func sub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

func percent(part, whole uint64) float32 {
	return float32(float64(part) / float64(whole) * 100)
}
