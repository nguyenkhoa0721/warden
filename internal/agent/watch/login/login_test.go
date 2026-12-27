package login_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/login"
	"warden/internal/core"
)

const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const ca = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		program, msg, kind string
		want               map[string]string
	}{
		{"sshd", "Accepted password for root from 203.0.113.5 port 50022 ssh2", core.EventLoginSucceeded,
			map[string]string{"user": "root", "method": "password", "source_ip": "203.0.113.5", "port": "50022"}},
		{"sshd", "Accepted publickey for deploy from 2001:db8::1 port 22 ssh2: ED25519 " + fp, core.EventLoginSucceeded,
			map[string]string{"fingerprint": fp, "source_ip": "2001:db8::1"}},
		{"sshd", "Accepted publickey for a from 10.0.0.1 port 2 ssh2: ED25519-CERT " + fp + " ID alice@corp (serial 7) CA ED25519 " + ca, core.EventLoginSucceeded,
			map[string]string{"fingerprint": fp, "cert_key_id": "alice@corp", "ca_fingerprint": ca}},
		{"sshd", "Failed password for invalid user admin from 198.51.100.7 port 4 ssh2", core.EventLoginFailed,
			map[string]string{"user": "admin", "source_ip": "198.51.100.7", "invalid_user": "true"}},
		{"sshd", "Invalid user oracle from 198.51.100.7 port 4", core.EventLoginFailed, map[string]string{"user": "oracle", "method": "", "invalid_user": "true"}},
		{"sshd", "pam_unix(sshd:session): session closed for user deploy", core.EventLoginEnded, map[string]string{"user": "deploy"}},
		{"sudo", "  alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/env TOKEN=abc ls", core.EventSudo,
			map[string]string{"user": "alice", "target_user": "root", "command": "/usr/bin/env TOKEN=*** ls", "result": ""}},
		{"sudo", "  bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/su", core.EventSudo, map[string]string{"result": "denied"}},
		{"sudo", "  bob : TTY=pts/0 ; PWD=/tmp/ ; USER=evil ; x ; USER=root ; COMMAND=/bin/ls", core.EventSudo, map[string]string{"target_user": "root"}},
		{"su", "pam_unix(su-l:session): session opened for user root(uid=0) by alice(uid=1000)", core.EventLoginSucceeded,
			map[string]string{"user": "root", "parent": "alice", "method": "su"}},
		{"su", "FAILED SU (to root) alice on pts/1", core.EventLoginFailed, map[string]string{"user": "root", "parent": "alice"}},
		{"sshd", "Server listening on 0.0.0.0 port 22.", "", nil},
	} {
		ev := login.Parse(tc.program, tc.msg)
		if tc.kind == "" {
			if ev != nil {
				t.Errorf("%q: got %v", tc.msg, ev)
			}
			continue
		}
		if ev == nil || ev.Kind != tc.kind {
			t.Errorf("%q: got %v", tc.msg, ev)
			continue
		}
		for k, v := range tc.want {
			if ev.Attributes[k] != v {
				t.Errorf("%q: %s = %q, want %q", tc.msg, k, ev.Attributes[k], v)
			}
		}
	}
}

// Whatever the user name or certificate ID says, a failure stays a failure and
// its source is sshd's or nothing.
func TestCraftedNames(t *testing.T) {
	const fake = "root from 6.6.6.6 port 22 ssh2"
	const real = " from 198.51.100.7 port 4444"
	fakeKey := fake + ": RSA " + ca
	for name, msg := range map[string]string{
		"fake suffix":          "Failed password for invalid user " + fake + real + " ssh2",
		"fake accept":          "Failed password for invalid user x\nAccepted password for " + fake + real + " ssh2",
		"accept text":          "Invalid user Accepted password for " + fake + real,
		"fake key in name":     "Failed publickey for invalid user " + fakeKey + real + " ssh2: ED25519 " + fp,
		"fake suffix in ID":    "Failed publickey for invalid user bob" + real + " ssh2: ED25519-CERT " + fp + " ID " + fake + " (serial 1) CA ED25519 " + ca,
		"ID ends like sshd":    "Failed publickey for bob" + real + " ssh2: ED25519-CERT " + fp + " ID " + fakeKey + " (serial 1) CA ED25519 " + ca,
		"padded to truncation": "Failed password for invalid user " + strings.Repeat("a", 1000) + " " + fake,
	} {
		ev := login.Parse("sshd", msg)
		if ev == nil {
			continue
		}
		a := ev.Attributes
		if ev.Kind != core.EventLoginFailed {
			t.Errorf("%s: kind %s", name, ev.Kind)
		}
		if ip := a["source_ip"]; ip != "" && ip != "198.51.100.7" {
			t.Errorf("%s: forged source %s", name, ip)
		}
		if f := a["fingerprint"]; f != "" && f != fp {
			t.Errorf("%s: forged fingerprint %s", name, f)
		}
	}
	ev := login.Parse("sshd", "Failed password for invalid user "+fake+real+" ssh2")
	if ev.Attributes["source_ip"] != "198.51.100.7" || ev.Attributes["user"] != fake {
		t.Errorf("%v", ev.Attributes)
	}
}

func journal(fields map[string]any) []byte {
	b, _ := json.Marshal(fields)
	return b
}

func TestJournalTrust(t *testing.T) {
	msg := "Accepted password for root from 6.6.6.6 port 1 ssh2"
	base := map[string]any{"__CURSOR": "s=1", "MESSAGE": msg, "SYSLOG_IDENTIFIER": "sshd", "_UID": "0", "_COMM": "sshd", "_EXE": "/usr/sbin/sshd", "_PID": "9", "__REALTIME_TIMESTAMP": "1000000"}
	for name, tc := range map[string]struct {
		change map[string]any
		ok     bool
	}{
		"real":               {nil, true},
		"no exe, root":       {map[string]any{"_EXE": ""}, true},
		"bytes":              {map[string]any{"MESSAGE": []int{'I', 'n', 'v', 'a', 'l', 'i', 'd', ' ', 'u', 's', 'e', 'r', ' ', 0xff, ' ', 'f', 'r', 'o', 'm', ' ', '1', '.', '2', '.', '3', '.', '4', ' ', 'p', 'o', 'r', 't', ' ', '1'}}, true},
		"logger":             {map[string]any{"_UID": "1000", "_COMM": "logger", "_EXE": "/usr/bin/logger"}, false},
		"root logger":        {map[string]any{"_COMM": "logger", "_EXE": "/usr/bin/logger"}, false},
		"user's own sshd":    {map[string]any{"_UID": "1000"}, false},
		"renamed copy":       {map[string]any{"_EXE": "/tmp/sshd"}, false},
		"renamed, no exe":    {map[string]any{"_UID": "1000", "_EXE": ""}, false},
		"sudo claiming sshd": {map[string]any{"_EXE": "/usr/bin/sudo"}, false},
		"unknown identifier": {map[string]any{"SYSLOG_IDENTIFIER": "cron"}, false},
		"no sender known":    {map[string]any{"_UID": "", "_EXE": "", "_COMM": ""}, false},
	} {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range tc.change {
			m[k] = v
		}
		ev, cursor := login.ParseJournal(journal(m))
		if (ev != nil) != tc.ok || cursor != "s=1" {
			t.Errorf("%s: event %v cursor %q", name, ev, cursor)
		}
	}
}

func TestTailRotation(t *testing.T) {
	root := t.TempDir()
	log := filepath.Join(root, "var/log/auth.log")
	os.MkdirAll(filepath.Dir(log), 0o755)
	line := func(user string) string {
		return "2026-12-27T10:00:00.1+00:00 host sshd[12]: Invalid user " + user + " from 1.2.3.4 port 5\n"
	}
	add := func(s string) {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	add(line("before"))
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	tail := &login.Tail{FS: fsys}
	var users []string
	poll := func() {
		if err := tail.Poll(func(ev *wardenv1.Event) {
			users = append(users, ev.Attributes["user"])
			if ev.Attributes[login.AttrLogSource] != "auth.log" {
				t.Error("source not marked")
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	add(line("one") + "Dec 27 10:00:01 host sshd[1]: Invalid user half")
	poll()
	add(" from 1.2.3.4 port 5\n")
	poll()
	add(line("late"))
	os.Rename(log, log+".1")
	add(line("new"))
	poll()
	restored := &login.Tail{FS: fsys}
	restored.Restore(tail.Position())
	tail = restored
	add(line("after"))
	poll()
	if got := strings.Join(users, ","); got != "one,half,late,new,after" {
		t.Errorf("users %s", got)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("x from 6.6.6.6 port 22 ssh2", uint8(0))
	f.Add("a ssh2: RSA "+fp, uint8(1))
	f.Add("Accepted password for root", uint8(2))
	f.Fuzz(func(t *testing.T, name string, form uint8) {
		// sshd escapes control characters before logging.
		if strings.ContainsAny(name, "\n\r\x00") {
			return
		}
		const real = " from 198.51.100.7 port 4444"
		var msg string
		switch form % 4 {
		case 0:
			msg = "Failed password for invalid user " + name + real + " ssh2"
		case 1:
			msg = "Failed publickey for invalid user " + name + real + " ssh2: ED25519 " + fp
		case 2:
			msg = "Invalid user " + name + real
		case 3:
			msg = "Failed publickey for bob" + real + " ssh2: ED25519-CERT " + fp + " ID " + name + " (serial 1) CA ED25519 " + ca
		}
		ev := login.Parse("sshd", msg)
		if ev == nil {
			return
		}
		if ev.Kind != core.EventLoginFailed {
			t.Fatalf("%q became %s", msg, ev.Kind)
		}
		if ip := ev.Attributes["source_ip"]; ip != "" && ip != "198.51.100.7" {
			t.Fatalf("%q forged source %s", msg, ip)
		}
		if got := ev.Attributes["fingerprint"]; got != "" && got != fp {
			t.Fatalf("%q forged fingerprint %s", msg, got)
		}
		login.Parse("sudo", name)
		login.Parse("su", name)
		login.ParseSyslog([]byte(name))
		login.ParseJournal([]byte(name))
	})
}
