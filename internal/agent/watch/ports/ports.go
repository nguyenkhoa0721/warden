// Package ports reports ports that start listening.
package ports

import (
	"cmp"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

const (
	maxPorts = 4096
	// One unprivileged user must not be able to crowd the others out.
	maxPerUser = 256
	// A service that restarts is not a new port.
	forget = 10 * time.Minute
)

// Snapshot returns the listening ports, keyed "<protocol> <address>:<port>",
// with the socket inode as value. UDP sockets on ephemeral ports are clients.
func Snapshot(f *watch.FS) (map[string]string, error) {
	sockets, err := f.Sockets()
	if err != nil {
		return nil, err
	}
	low, high := 32768, 60999
	if b, err := f.ReadProc("/proc/sys/net/ipv4/ip_local_port_range", 64); err == nil {
		if r := strings.Fields(string(b)); len(r) == 2 {
			low, _ = strconv.Atoi(r[0])
			high, _ = strconv.Atoi(r[1])
		}
	}
	// Root's first, whatever anyone else does.
	slices.SortStableFunc(sockets, func(a, b watch.Socket) int {
		return cmp.Compare(min(len(strings.TrimLeft(a.UID, "0")), 1), min(len(strings.TrimLeft(b.UID, "0")), 1))
	})
	out, users := map[string]string{}, map[string]int{}
	for _, s := range sockets {
		port := int(s.Local.Port())
		if !s.Listening || s.Protocol == "udp" && port >= low && port <= high || len(out) >= maxPorts {
			continue
		}
		key := s.Protocol + " " + s.Local.String()
		if _, ok := out[key]; !ok && s.UID != "0" {
			if users[s.UID] >= maxPerUser {
				continue
			}
			users[s.UID]++
		}
		out[key] = s.Inode
	}
	return out, nil
}

// New returns the watcher. Procfs sends no notification, so it polls.
func New(f *watch.FS, b watch.Baseline, now func() time.Time, logger *slog.Logger) *watch.Differ {
	seen := map[string]time.Time{}
	inodes := map[string]string{}
	d := &watch.Differ{ID: "ports", Baseline: &sticky{Baseline: b, seen: seen, now: now}, Logger: logger, Interval: 30 * time.Second}
	d.Scan = func(context.Context) (map[string]string, error) {
		current, err := Snapshot(f)
		if err != nil {
			return nil, err
		}
		t := now()
		for key, inode := range current {
			seen[key], inodes[key] = t, inode
		}
		out := map[string]string{}
		for key, last := range seen {
			if t.Sub(last) > forget {
				delete(seen, key)
				delete(inodes, key)
				continue
			}
			out[key] = ""
		}
		return out, nil
	}
	d.Report = func(_ context.Context, c watch.Change, emit watch.Emit) {
		if c.Type != watch.Added {
			return
		}
		protocol, address, _ := strings.Cut(c.Key, " ")
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return
		}
		attrs := map[string]string{core.AttrProtocol: protocol, core.AttrPort: strconv.Itoa(int(ap.Port())), "address": ap.Addr().String()}
		if inode := inodes[c.Key]; inode != "" {
			if pid, ok := f.SocketOwners(map[string]bool{inode: true})[inode]; ok {
				if p, err := f.Process(pid); err == nil {
					attrs[core.AttrPID] = strconv.Itoa(pid)
					attrs[core.AttrStartTicks] = strconv.FormatUint(p.StartTicks, 10)
					attrs[core.AttrExecutable] = p.Exe
					attrs[core.AttrContainerID] = p.Container
				}
				if info, err := f.Lstat("/proc/" + strconv.Itoa(pid)); err == nil {
					if st, ok := info.Sys().(*syscall.Stat_t); ok {
						attrs[watch.AttrUID] = strconv.FormatUint(uint64(st.Uid), 10)
					}
				}
			}
		}
		emit(watch.Info(core.EventPortOpened, protocol+"/"+strconv.Itoa(int(ap.Port())), attrs))
	}
	return d
}

// sticky treats ports in a loaded baseline as just seen, so that one which is
// briefly closed at startup is not reported when it returns.
type sticky struct {
	watch.Baseline
	seen map[string]time.Time
	now  func() time.Time
}

func (s *sticky) Load(ctx context.Context, name string) (map[string]string, bool, error) {
	entries, found, err := s.Baseline.Load(ctx, name)
	for key := range entries {
		s.seen[key] = s.now()
	}
	return entries, found, err
}
