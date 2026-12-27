package collect

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ClockTicks is USER_HZ, the unit of the times in /proc; Linux exposes 100 to
// user space on every architecture the agent is built for.
const ClockTicks = 100

// PFKthread is the flag /proc/<pid>/stat carries for a kernel thread.
const PFKthread = 0x00200000

// ProcStat is what /proc/<pid>/stat says about a process.
type ProcStat struct {
	PID        int
	Comm       string
	State      byte
	PPID       int
	Flags      uint64
	UTime      uint64
	STime      uint64
	StartTicks uint64 // since boot; with PID, identifies a process
	RSSPages   uint64
}

var errBadStat = errors.New("malformed stat line")

// ParseStat parses the contents of /proc/<pid>/stat. The command name is taken
// up to the last ')', because a process may put ')' and spaces in it.
func ParseStat(data []byte) (ProcStat, error) {
	open := bytes.IndexByte(data, '(')
	end := bytes.LastIndexByte(data, ')')
	if open < 2 || end < open {
		return ProcStat{}, errBadStat
	}
	pid, err := strconv.Atoi(string(data[:open-1]))
	if err != nil {
		return ProcStat{}, errBadStat
	}
	s := ProcStat{PID: pid, Comm: string(data[open+1 : end])}
	rest := data[end+1:]
	// Fields are numbered as in proc(5); the first after ')' is 3.
	for field := 3; field <= 24; field++ {
		rest = bytes.TrimLeft(rest, " ")
		i := bytes.IndexByte(rest, ' ')
		if i < 0 {
			i = len(rest)
		}
		if i == 0 {
			return ProcStat{}, errBadStat
		}
		v := rest[:i]
		rest = rest[i:]
		switch field {
		case 3:
			s.State = v[0]
		case 4:
			s.PPID = int(parseUint(v))
		case 9:
			s.Flags = parseUint(v)
		case 14:
			s.UTime = parseUint(v)
		case 15:
			s.STime = parseUint(v)
		case 22:
			s.StartTicks = parseUint(v)
		case 24:
			s.RSSPages = parseUint(v)
		}
	}
	return s, nil
}

// ReadStat reads the stat file of one process under root ("/" on a server).
func ReadStat(root string, pid int) (ProcStat, error) {
	data, err := ReadBounded(rooted(root, "proc/"+strconv.Itoa(pid)+"/stat"), 4096)
	if err != nil {
		return ProcStat{}, err
	}
	return ParseStat(data)
}

// ReadBounded reads at most limit bytes of a file.
func ReadBounded(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(limit)))
}

// CmdlineArgs splits the contents of /proc/<pid>/cmdline.
func CmdlineArgs(data []byte) []string {
	data = bytes.TrimRight(data, "\x00")
	if len(data) == 0 {
		return nil
	}
	return strings.Split(string(data), "\x00")
}

// CgroupOf returns the cgroup v2 path of a process, or "" when unknown.
func CgroupOf(root string, pid int) string {
	data, err := ReadBounded(rooted(root, "proc/"+strconv.Itoa(pid)+"/cgroup"), 4096)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			p = strings.TrimSuffix(p, "\n")
			// A path that climbs out is from another namespace.
			// Names may hold "..", which must not look like one.
			if slices.Contains(strings.Split(p, "/"), "..") {
				return ""
			}
			return p
		}
	}
	return ""
}

var containerCgroup = regexp.MustCompile(`(?:/docker-|/docker/)([0-9a-f]{64})(?:\.scope)?(?:/|$)`)

// ContainerIDFromCgroup returns the Docker container a cgroup path belongs to,
// or "".
func ContainerIDFromCgroup(cgroup string) string {
	m := containerCgroup.FindStringSubmatch(cgroup)
	if m == nil {
		return ""
	}
	return m[1]
}

func rooted(root, path string) string {
	return strings.TrimSuffix(root, "/") + "/" + path
}

func parseUint(b []byte) uint64 {
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + uint64(c-'0')
	}
	return n
}
