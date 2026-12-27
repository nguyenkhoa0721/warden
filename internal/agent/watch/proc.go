package watch

import (
	"bytes"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Process is what /proc says about one process.
type Process struct {
	PID, PPID  int
	Comm       string
	Args       []string // at most 8 KiB of the command line
	Exe        string   // without the " (deleted)" suffix; empty for kernel threads
	Deleted    bool     // the executable was unlinked
	StartTicks uint64
	CPUTicks   uint64 // user plus system time
	Container  string // Docker container ID, if any
}

// PIDs lists the processes below /proc.
func (f *FS) PIDs() ([]int, error) {
	entries, err := f.List("/proc", 1<<17)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	var out []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out, nil
}

// ProcessStat reads only /proc/pid/stat.
func (f *FS) ProcessStat(pid int) (Process, error) {
	b, err := f.ReadProc("/proc/"+strconv.Itoa(pid)+"/stat", 4096)
	if err != nil {
		return Process{}, err
	}
	// The name is in parentheses and may itself contain them and spaces.
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 0 || end < open {
		return Process{}, fmt.Errorf("parse stat of process %d", pid)
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 {
		return Process{}, fmt.Errorf("parse stat of process %d", pid)
	}
	p := Process{PID: pid, Comm: string(b[open+1 : end])}
	p.PPID, _ = strconv.Atoi(fields[1])
	user, _ := strconv.ParseUint(fields[11], 10, 64)
	system, _ := strconv.ParseUint(fields[12], 10, 64)
	p.CPUTicks = user + system
	p.StartTicks, _ = strconv.ParseUint(fields[19], 10, 64)
	return p, nil
}

// Process reads everything about pid. Only a missing stat file is an error.
func (f *FS) Process(pid int) (Process, error) {
	p, err := f.ProcessStat(pid)
	if err != nil {
		return p, err
	}
	dir := "/proc/" + strconv.Itoa(pid)
	if exe, err := f.Readlink(dir + "/exe"); err == nil {
		p.Exe, p.Deleted = strings.CutSuffix(exe, " (deleted)")
	}
	if b, err := f.ReadProc(dir+"/cmdline", 8192); err == nil && len(b) > 0 {
		p.Args = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	if b, err := f.ReadProc(dir+"/cgroup", 4096); err == nil {
		p.Container = ContainerID(string(b))
	}
	return p, nil
}

// ContainerID extracts a Docker container ID from a cgroup file.
func ContainerID(cgroup string) string {
	for _, part := range strings.FieldsFunc(cgroup, func(r rune) bool { return r == '/' || r == '\n' }) {
		part = strings.TrimSuffix(strings.TrimPrefix(part, "docker-"), ".scope")
		if len(part) == 64 && strings.Trim(part, "0123456789abcdef") == "" {
			return part
		}
	}
	return ""
}

// SocketOwners maps socket inodes to a process holding them, for the inodes
// asked about.
func (f *FS) SocketOwners(inodes map[string]bool) map[string]int {
	out := map[string]int{}
	pids, err := f.PIDs()
	if err != nil {
		return out
	}
	for _, pid := range pids {
		if len(out) == len(inodes) {
			break
		}
		dir := path.Join("/proc", strconv.Itoa(pid), "fd")
		fds, err := f.List(dir, 4096)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := f.Readlink(dir + "/" + fd.Name())
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(target, "socket:["); ok {
				if inode = strings.TrimSuffix(inode, "]"); inodes[inode] {
					out[inode] = pid
				}
			}
		}
	}
	return out
}
