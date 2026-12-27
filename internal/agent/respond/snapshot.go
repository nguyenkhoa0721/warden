package respond

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/collect"
	"warden/internal/agent/dockerapi"
)

// Bounds of an evidence snapshot.
const (
	SnapshotTimeout  = 15 * time.Second
	MaxSnapshotBytes = 2 << 20

	maxSnapshotProcesses = 2000
	maxConnections       = 2000
	maxFiles             = 300
	maxLines             = 100
	maxKeys              = 500
	maxModules           = 500
	maxFileBytes         = 64 << 10
)

// Snapshot is what was on the server at one moment, for investigation.
// Environment values and private keys are never in it.
type Snapshot struct {
	TakenAt     time.Time           `json:"taken_at"`
	Processes   []SnapshotProcess   `json:"processes"`
	Connections []Connection        `json:"connections"`
	Sessions    []Session           `json:"sessions"`
	Cron        []SnapshotFile      `json:"cron"`
	Units       []SnapshotFile      `json:"units"`
	Keys        []AuthorizedKey     `json:"authorized_keys"`
	Modules     []string            `json:"kernel_modules"`
	Containers  []SnapshotContainer `json:"containers"`
	// Truncated names the sections that were cut to fit, Errors what could
	// not be read.
	Truncated []string `json:"truncated,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

// SnapshotProcess is one process. Its environment is not read.
type SnapshotProcess struct {
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid"`
	UID        string `json:"uid,omitempty"`
	StartTicks uint64 `json:"start_ticks"`
	State      string `json:"state"`
	Name       string `json:"name"`
	Executable string `json:"exe,omitempty"`
	Command    string `json:"command,omitempty"`
	Cgroup     string `json:"cgroup,omitempty"`
}

// Connection is one TCP or UDP socket.
type Connection struct {
	Protocol string `json:"protocol"`
	Local    string `json:"local"`
	Remote   string `json:"remote"`
	State    uint8  `json:"state"`
	PID      int    `json:"pid,omitempty"`
}

// Session is a login session known to systemd.
type Session struct {
	ID         string `json:"id"`
	User       string `json:"user,omitempty"`
	RemoteHost string `json:"remote_host,omitempty"`
	TTY        string `json:"tty,omitempty"`
	Service    string `json:"service,omitempty"`
	State      string `json:"state,omitempty"`
	Leader     string `json:"leader_pid,omitempty"`
}

// SnapshotFile is a crontab or unit file: its digest and, redacted, the lines
// that say what it runs.
type SnapshotFile struct {
	Path     string   `json:"path"`
	LinkTo   string   `json:"link_to,omitempty"`
	SHA256   string   `json:"sha256,omitempty"`
	Modified string   `json:"modified,omitempty"`
	Lines    []string `json:"lines,omitempty"`
}

// AuthorizedKey is a public key that may log in.
type AuthorizedKey struct {
	User        string   `json:"user"`
	Path        string   `json:"path"`
	Type        string   `json:"type"`
	Fingerprint string   `json:"fingerprint"`
	Comment     string   `json:"comment,omitempty"`
	Options     []string `json:"options,omitempty"`
}

// SnapshotContainer is a container without its environment, command or labels.
type SnapshotContainer struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Image       string            `json:"image"`
	State       string            `json:"state"`
	Privileged  bool              `json:"privileged"`
	NetworkMode string            `json:"network_mode,omitempty"`
	PIDMode     string            `json:"pid_mode,omitempty"`
	CapAdd      []string          `json:"cap_add,omitempty"`
	Mounts      []dockerapi.Mount `json:"mounts,omitempty"`
}

// Snapshot collects evidence and returns it as JSON of at most
// MaxSnapshotBytes. What fails or runs out of time is listed in it rather than
// failing the whole.
func (r *Responder) Snapshot(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, SnapshotTimeout)
	defer cancel()
	s := &Snapshot{TakenAt: r.opt.Now().UTC()}
	users := r.accounts()
	// Most perishable first, in case time runs out.
	for _, section := range []struct {
		name string
		take func(context.Context, *Snapshot) error
	}{
		{"processes", r.processes},
		{"connections", r.connections},
		{"sessions", r.sessions},
		{"containers", r.containerList},
		{"modules", r.modules},
		{"cron", r.cron},
		{"units", func(ctx context.Context, s *Snapshot) error { return r.units(ctx, s, users) }},
		{"authorized_keys", func(ctx context.Context, s *Snapshot) error { return r.keys(ctx, s, users) }},
	} {
		if ctx.Err() != nil {
			s.Errors = append(s.Errors, section.name+": out of time")
			continue
		}
		if err := section.take(ctx, s); err != nil {
			s.Errors = append(s.Errors, section.name+": "+clip(err.Error()))
		}
	}
	return marshalBounded(s, MaxSnapshotBytes)
}

// marshalBounded halves the largest section until the whole fits.
func marshalBounded(s *Snapshot, limit int) ([]byte, error) {
	for {
		data, err := json.Marshal(s)
		if err != nil || len(data) <= limit {
			return data, err
		}
		sections := []struct {
			name string
			n    int
			v    any
			cut  func()
		}{
			{"processes", len(s.Processes), s.Processes, func() { s.Processes = s.Processes[:len(s.Processes)/2] }},
			{"connections", len(s.Connections), s.Connections, func() { s.Connections = s.Connections[:len(s.Connections)/2] }},
			{"sessions", len(s.Sessions), s.Sessions, func() { s.Sessions = s.Sessions[:len(s.Sessions)/2] }},
			{"cron", len(s.Cron), s.Cron, func() { s.Cron = s.Cron[:len(s.Cron)/2] }},
			{"units", len(s.Units), s.Units, func() { s.Units = s.Units[:len(s.Units)/2] }},
			{"authorized_keys", len(s.Keys), s.Keys, func() { s.Keys = s.Keys[:len(s.Keys)/2] }},
			{"kernel_modules", len(s.Modules), s.Modules, func() { s.Modules = s.Modules[:len(s.Modules)/2] }},
			{"containers", len(s.Containers), s.Containers, func() { s.Containers = s.Containers[:len(s.Containers)/2] }},
		}
		largest, size := -1, 0
		for i, sec := range sections {
			b, err := json.Marshal(sec.v)
			if err != nil {
				return nil, err
			}
			if sec.n > 0 && len(b) > size {
				largest, size = i, len(b)
			}
		}
		if largest < 0 {
			return nil, errors.New("snapshot cannot be made to fit")
		}
		sections[largest].cut()
		if name := sections[largest].name; !slices.Contains(s.Truncated, name) {
			s.Truncated = append(s.Truncated, name)
		}
	}
}

func clip(s string) string {
	if len(s) > 512 {
		s = s[:512]
	}
	return strings.ToValidUTF8(s, "?")
}

func (s *Snapshot) cut(name string) {
	if !slices.Contains(s.Truncated, name) {
		s.Truncated = append(s.Truncated, name)
	}
}

// openRegular refuses links and anything that is not a plain file, so that a
// planted link or pipe cannot make root read or wait on something else.
func openRegular(path string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, info, nil
}

func readRegular(path string) ([]byte, fs.FileInfo, error) {
	f, info, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
	return data, info, err
}

// dirNames lists a directory in order; a missing one is empty.
func (r *Responder) dirNames(dir string) []string {
	f, err := os.Open(r.path(dir))
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(4 * maxFiles)
	slices.Sort(names)
	return names
}

func (r *Responder) processes(ctx context.Context, s *Snapshot) error {
	var pids []int
	for _, e := range r.allNames("proc") {
		if pid, err := strconv.Atoi(e); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	var list []SnapshotProcess
	for _, pid := range pids {
		if ctx.Err() != nil {
			s.cut("processes")
			break
		}
		st, err := collect.ReadStat(r.opt.Root, pid)
		if err != nil || st.Flags&collect.PFKthread != 0 {
			continue
		}
		p := SnapshotProcess{
			PID: pid, PPID: st.PPID, StartTicks: st.StartTicks, State: string(rune(st.State)),
			Name: clip(st.Comm), Cgroup: clip(collect.CgroupOf(r.opt.Root, pid)),
		}
		if exe, err := os.Readlink(r.proc(pid, "exe")); err == nil {
			p.Executable = clip(exe)
		}
		if data, err := collect.ReadBounded(r.proc(pid, "cmdline"), 8192); err == nil {
			p.Command = collect.RedactArgs(collect.CmdlineArgs(data))
		}
		if data, err := collect.ReadBounded(r.proc(pid, "status"), 8192); err == nil {
			for line := range strings.Lines(string(data)) {
				if f := strings.Fields(line); len(f) > 2 && f[0] == "Uid:" {
					p.UID = f[2]
				}
			}
		}
		list = append(list, p)
	}
	// Newest first, so that cutting keeps what started most recently.
	slices.SortFunc(list, func(a, b SnapshotProcess) int { return cmp.Compare(b.StartTicks, a.StartTicks) })
	if len(list) > maxSnapshotProcesses {
		list = list[:maxSnapshotProcesses]
		s.cut("processes")
	}
	s.Processes = list
	return nil
}

func (r *Responder) allNames(dir string) []string {
	f, err := os.Open(r.path(dir))
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(1 << 17)
	return names
}

func (r *Responder) connections(_ context.Context, s *Snapshot) error {
	sockets, err := collect.Sockets(r.opt.Root, 1<<16)
	// Established and listening before the closing ones.
	rank := func(state uint8) int {
		switch state {
		case 0x01:
			return 0
		case 0x0A, 0x07:
			return 1
		}
		return 2
	}
	slices.SortStableFunc(sockets, func(a, b collect.Socket) int { return cmp.Compare(rank(a.State), rank(b.State)) })
	if len(sockets) > maxConnections {
		sockets = sockets[:maxConnections]
		s.cut("connections")
	}
	inodes := map[uint64]bool{}
	for _, c := range sockets {
		if c.Inode != 0 {
			inodes[c.Inode] = true
		}
	}
	owners := collect.SocketOwners(r.opt.Root, inodes)
	for _, c := range sockets {
		proto := "tcp"
		if c.Protocol == wardenv1.Protocol_PROTOCOL_UDP {
			proto = "udp"
		}
		s.Connections = append(s.Connections, Connection{
			Protocol: proto, Local: c.Local.String(), Remote: c.Remote.String(),
			State: c.State, PID: owners[c.Inode],
		})
	}
	return err
}

func (r *Responder) sessions(_ context.Context, s *Snapshot) error {
	for _, name := range r.dirNames("run/systemd/sessions") {
		if len(s.Sessions) >= maxFiles {
			s.cut("sessions")
			break
		}
		data, _, err := readRegular(r.path("run/systemd/sessions/" + name))
		if err != nil {
			continue // the .ref entries are pipes
		}
		v := Session{ID: clip(name)}
		for line := range strings.Lines(string(data)) {
			k, val, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
			val = clip(val)
			switch k {
			case "USER":
				v.User = val
			case "REMOTE_HOST":
				v.RemoteHost = val
			case "TTY":
				v.TTY = val
			case "SERVICE":
				v.Service = val
			case "STATE":
				v.State = val
			case "LEADER":
				v.Leader = val
			}
		}
		s.Sessions = append(s.Sessions, v)
	}
	return nil
}

func (r *Responder) containerList(ctx context.Context, s *Snapshot) error {
	if r.opt.Containers == nil {
		return nil
	}
	list, err := r.opt.Containers.Containers(ctx)
	if errors.Is(err, dockerapi.ErrUnavailable) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, c := range list {
		s.Containers = append(s.Containers, SnapshotContainer{
			ID: c.ID, Name: clip(c.Name), Image: collect.RedactLine(c.Image), State: c.State,
			Privileged: c.Privileged, NetworkMode: clip(c.NetworkMode), PIDMode: clip(c.PIDMode),
			CapAdd: c.CapAdd, Mounts: c.Mounts,
		})
	}
	return nil
}

func (r *Responder) modules(_ context.Context, s *Snapshot) error {
	data, err := collect.ReadBounded(r.path("proc/modules"), 1<<20)
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Fields(line); len(f) > 1 {
			if len(s.Modules) >= maxModules {
				s.cut("kernel_modules")
				break
			}
			s.Modules = append(s.Modules, clip(f[0]))
		}
	}
	return nil
}

// file describes one configuration file, keeping the lines pick returns.
func (r *Responder) file(name string, pick func(line string) string) (SnapshotFile, bool) {
	full := r.path(name)
	info, err := os.Lstat(full)
	if err != nil {
		return SnapshotFile{}, false
	}
	out := SnapshotFile{Path: clip("/" + name), Modified: info.ModTime().UTC().Format(time.RFC3339)}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(full)
		out.LinkTo = clip(target)
		return out, err == nil
	}
	data, _, err := readRegular(full)
	if err != nil {
		return SnapshotFile{}, false
	}
	sum := sha256.Sum256(data)
	out.SHA256 = hex.EncodeToString(sum[:])
	// A command continued over lines is one command, or a secret on the
	// second line would be seen without the option naming it.
	text := strings.ReplaceAll(string(data), "\\\n", " ")
	inKey := false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "PRIVATE KEY") {
			inKey = strings.Contains(line, "BEGIN")
			continue
		}
		if inKey || line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if l := pick(line); l != "" && len(out.Lines) < maxLines {
			out.Lines = append(out.Lines, l)
		}
	}
	return out, true
}

// cronLine hides the value of every variable a crontab sets.
func cronLine(line string) string {
	if name, _, ok := strings.Cut(line, "="); ok {
		name = strings.TrimSpace(name)
		if name != "" && !strings.ContainsAny(name, " \t/*@") {
			return collect.RedactLine(name) + "=***"
		}
	}
	return collect.RedactLine(line)
}

// unitLine keeps what a unit runs and when. Environment= is left out whole.
func unitLine(line string) string {
	key, _, ok := strings.Cut(line, "=")
	if !ok {
		return ""
	}
	switch key = strings.TrimSpace(key); {
	case strings.HasPrefix(key, "Exec"), strings.HasPrefix(key, "On"), strings.HasPrefix(key, "Listen"),
		key == "User", key == "Unit":
		return collect.RedactLine(line)
	}
	return ""
}

func (r *Responder) addFile(s *Snapshot, list *[]SnapshotFile, section, name string, pick func(string) string) {
	if len(*list) >= maxFiles {
		s.cut(section)
		return
	}
	if f, ok := r.file(name, pick); ok {
		*list = append(*list, f)
	}
}

func (r *Responder) cron(ctx context.Context, s *Snapshot) error {
	for _, name := range []string{"etc/crontab", "etc/anacrontab"} {
		r.addFile(s, &s.Cron, "cron", name, cronLine)
	}
	for _, dir := range []string{"etc/cron.d", "var/spool/cron/crontabs", "var/spool/cron", "var/spool/cron/atjobs"} {
		for _, name := range r.dirNames(dir) {
			r.addFile(s, &s.Cron, "cron", dir+"/"+name, cronLine)
		}
	}
	// These are scripts; their digest and date show a change.
	for _, dir := range []string{"etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly"} {
		for _, name := range r.dirNames(dir) {
			r.addFile(s, &s.Cron, "cron", dir+"/"+name, func(string) string { return "" })
		}
	}
	return ctx.Err()
}

type account struct{ name, home string }

// accounts lists the users that can have keys and units of their own.
func (r *Responder) accounts() []account {
	data, err := collect.ReadBounded(r.path("etc/passwd"), 1<<20)
	if err != nil {
		return nil
	}
	var out []account
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 || len(out) >= 200 {
			continue
		}
		home := strings.Trim(f[5], "/")
		canLogin := !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "/false")
		if home == "" || strings.Contains(home, "..") || (f[2] != "0" && !canLogin && !strings.HasPrefix(home, "home/")) {
			continue
		}
		out = append(out, account{clip(f[0]), home})
	}
	return out
}

func (r *Responder) units(ctx context.Context, s *Snapshot, users []account) error {
	dirs := []string{"etc/systemd/system", "run/systemd/system", "usr/local/lib/systemd/system", "etc/systemd/user"}
	for _, u := range users {
		dirs = append(dirs, u.home+"/.config/systemd/user")
	}
	for _, dir := range dirs {
		for _, name := range r.dirNames(dir) {
			for _, suffix := range []string{".service", ".timer", ".socket", ".path"} {
				if strings.HasSuffix(name, suffix) {
					r.addFile(s, &s.Units, "units", dir+"/"+name, unitLine)
				}
			}
		}
	}
	return ctx.Err()
}

func (r *Responder) keys(ctx context.Context, s *Snapshot, users []account) error {
	for _, u := range users {
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			path := u.home + "/.ssh/" + name
			data, _, err := readRegular(r.path(path))
			if err != nil {
				continue
			}
			for line := range strings.Lines(string(data)) {
				key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
				if err != nil {
					continue
				}
				if len(s.Keys) >= maxKeys {
					s.cut("authorized_keys")
					return nil
				}
				k := AuthorizedKey{
					User: u.name, Path: clip("/" + path), Type: key.Type(),
					Fingerprint: ssh.FingerprintSHA256(key), Comment: keyComment(comment),
				}
				for _, o := range options {
					k.Options = append(k.Options, keyOption(o))
				}
				s.Keys = append(s.Keys, k)
			}
		}
	}
	return ctx.Err()
}

// keyComment redacts a key comment, which anyone who adds a key can write.
func keyComment(c string) string {
	// A long run of base64 in a comment may be anything, including key
	// material, so it is not repeated.
	for _, w := range strings.Fields(c) {
		if _, err := base64.StdEncoding.DecodeString(w); err == nil && len(w) >= 64 {
			return "***"
		}
	}
	return collect.RedactLine(c)
}

func keyOption(o string) string {
	if strings.HasPrefix(strings.ToLower(o), "environment=") {
		name, _, _ := strings.Cut(o[len("environment="):], "=")
		return "environment=" + collect.RedactLine(strings.Trim(name, `"`)) + "=***"
	}
	return collect.RedactLine(o)
}
