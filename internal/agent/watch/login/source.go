package login

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

// Where the real programs live. journald fills _EXE itself, so a process that
// merely calls itself sshd does not match.
var executables = map[string]string{
	"/usr/sbin/sshd": ProgramSSHD, "/usr/local/sbin/sshd": ProgramSSHD,
	"/usr/lib/openssh/sshd-session": ProgramSSHD, "/usr/lib/openssh/sshd-auth": ProgramSSHD,
	"/usr/libexec/openssh/sshd-session": ProgramSSHD, "/usr/libexec/openssh/sshd-auth": ProgramSSHD,
	"/usr/lib/ssh/sshd-session": ProgramSSHD, "/usr/lib/ssh/sshd-auth": ProgramSSHD,
	"/usr/bin/sudo": ProgramSudo, "/bin/sudo": ProgramSudo,
	"/usr/bin/su": ProgramSu, "/bin/su": ProgramSu,
}

var programs = map[string]string{
	"sshd": ProgramSSHD, "sshd-session": ProgramSSHD, "sshd-auth": ProgramSSHD,
	"sudo": ProgramSudo, "su": ProgramSu,
}

type entry struct {
	Cursor     string          `json:"__CURSOR"`
	Realtime   string          `json:"__REALTIME_TIMESTAMP"`
	Message    json.RawMessage `json:"MESSAGE"`
	Identifier string          `json:"SYSLOG_IDENTIFIER"`
	UID        string          `json:"_UID"`
	Comm       string          `json:"_COMM"`
	Exe        string          `json:"_EXE"`
	PID        string          `json:"_PID"`
}

// ParseJournal parses one line of journalctl's JSON output. The cursor is
// returned even when the entry means nothing.
func ParseJournal(line []byte) (ev *wardenv1.Event, cursor string) {
	var e entry
	if json.Unmarshal(line, &e) != nil {
		return nil, ""
	}
	program := trustedProgram(e)
	if program == "" {
		return nil, e.Cursor
	}
	var msg string
	if json.Unmarshal(e.Message, &msg) != nil {
		var raw []int // journalctl prints non-UTF-8 text as an array of bytes
		if json.Unmarshal(e.Message, &raw) != nil {
			return nil, e.Cursor
		}
		b := make([]byte, len(raw))
		for i, v := range raw {
			b[i] = byte(v)
		}
		msg = strings.ToValidUTF8(string(b), "?")
	}
	if ev = Parse(program, msg); ev == nil {
		return nil, e.Cursor
	}
	if us, err := strconv.ParseInt(e.Realtime, 10, 64); err == nil {
		ev.At = timestamppb.New(time.UnixMicro(us))
	}
	if e.PID != "" {
		ev.Attributes[core.AttrPID] = e.PID
	}
	return ev, e.Cursor
}

// trustedProgram decides which parser may see an entry, using only fields a
// sender cannot set.
func trustedProgram(e entry) string {
	claimed := programs[e.Identifier]
	if claimed == "" {
		return ""
	}
	if e.Exe != "" {
		if executables[strings.TrimSuffix(e.Exe, " (deleted)")] != claimed {
			return ""
		}
	} else if e.UID != "0" || programs[path.Base(e.Comm)] != claimed {
		return ""
	}
	// Anyone can run their own sshd; only root's serves logins.
	if claimed == ProgramSSHD && e.UID != "0" {
		return ""
	}
	return claimed
}

var syslogLine = regexp.MustCompile(`^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) \S+ (sshd|sshd-session|sshd-auth|sudo|su)(?:\[(\d{1,10})\])?: (.*)$`)

// ParseSyslog parses one line of auth.log. The file does not say who wrote a
// line, so events carry AttrLogSource.
func ParseSyslog(line []byte) *wardenv1.Event {
	m := syslogLine.FindSubmatch(bytes.TrimRight(line, "\r\n"))
	if m == nil {
		return nil
	}
	ev := Parse(programs[string(m[1])], string(m[3]))
	if ev == nil {
		return nil
	}
	ev.Attributes[AttrLogSource] = "auth.log"
	if len(m[2]) > 0 {
		ev.Attributes[core.AttrPID] = string(m[2])
	}
	return ev
}
