package detect

import (
	"slices"
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
)

// The literal kinds and attributes agents send, copied from
// internal/agent/watch and its contract test. They are spelled out, not built
// from constants, so that a change on either side shows.
func wire(line string) *wardenv1.Event {
	kind, rest, _ := strings.Cut(line, " ")
	e := &wardenv1.Event{Kind: kind, Attributes: map[string]string{}}
	key := ""
	// A word without "=" continues the value before it.
	for _, word := range strings.Fields(rest) {
		if k, v, ok := strings.Cut(word, "="); ok && !strings.HasPrefix(k, "-") {
			key = k
			e.Attributes[key] = v
		} else {
			e.Attributes[key] += " " + word
		}
	}
	return e
}

func ids(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func TestWatchContract(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const from = " source_ip=192.0.2.1"
	strange := StaticContext{UnknownIP: true, UnknownKey: true}
	for _, tc := range []struct {
		line string
		ctx  StaticContext
		want []string
	}{
		{"login.succeeded user=root" + from + " method=password", StaticContext{}, []string{"login.root_password"}},
		{"login.succeeded user=root" + from + " method=keyboard-interactive", StaticContext{}, []string{"login.root_password"}},
		{"login.succeeded user=a" + from + " method=publickey fingerprint=" + fp + " cert_key_id=term-1", strange, []string{"login.unknown_source"}},
		{"login.succeeded user=a source_ip=127.0.0.1 method=publickey fingerprint=" + fp + " cert_key_id=(empty)", strange, []string{"login.forged_terminal"}},
		{"login.failed user=root" + from + " method=publickey fingerprint=" + fp, StaticContext{TrapKeys: map[string]bool{fp: true}}, []string{"trap.ssh_key"}},
		{"login.failed user=x from 1.1.1.1 port 1" + from + " method=publickey fingerprint=" + fp, StaticContext{TrapKeys: map[string]bool{fp: true}}, []string{"trap.ssh_key"}},
		{"login.failed user=backupadm" + from, StaticContext{TrapUsers: map[string]bool{"backupadm": true}}, []string{"trap.user"}},
		{"process.unexpected_shell indicator=shell_from_service pid=12 start_ticks=77 exe=/usr/bin/dash parent=nginx", StaticContext{}, []string{"process.unexpected_shell"}},
		{"process.suspicious indicator=temp_or_deleted_exe pid=20 start_ticks=77 exe=/tmp/k (deleted) parent=cron", StaticContext{}, []string{"process.suspicious"}},
		{"process.miner_indicator indicator=miner_args,fake_kernel_thread,web_or_cron_child pid=20 start_ticks=77 exe=/tmp/k (deleted) parent=cron", StaticContext{}, []string{"process.miner"}},
		{"process.miner_indicator indicator=pool_connection pid=21 start_ticks=1", StaticContext{}, []string{"process.miner"}},
		{"process.miner_indicator indicator=high_cpu_new pid=22 start_ticks=1", StaticContext{}, nil},
		{"account.group_member_added user=a group=docker", StaticContext{}, []string{"account.privileged_group"}},
		{"login.failed suppressed=40", strange, []string{"volume.suppressed"}},
		{"login.succeeded suppressed=3", strange, []string{"volume.suppressed"}},
		{"account.group_member_added suppressed=3", strange, []string{"volume.suppressed"}},
		{"account.authorized_key_added suppressed=3", strange, []string{"volume.suppressed"}},
		{"file.changed suppressed=3", strange, []string{"volume.suppressed"}},
	} {
		now := start
		got := ids(NewEngine(clock(&now)).Process("s1", wire(tc.line), tc.ctx))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestFailedAttemptsNotLines(t *testing.T) {
	const notice = "login.failed user=u invalid_user=true source_ip=192.0.2.1 port="
	const password = "login.failed user=u invalid_user=true method=password source_ip=192.0.2.1 port="
	const success = "login.succeeded user=deploy method=publickey source_ip=192.0.2.1 port=9"
	pairs := func(n int) (out []string) {
		for _, port := range []string{"1", "2", "3", "4", "5"}[:n] {
			out = append(out, notice+port, password+port)
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		lines []string
		want  bool
	}{
		{"four passwords, eight lines", pairs(4), false},
		{"five passwords", pairs(5), true},
		{"five keys, notices only", []string{notice + "1", notice + "2", notice + "3", notice + "4", notice + "5"}, true},
		{"five passwords on one connection", []string{notice + "1", password + "1", password + "1", password + "1", password + "1", password + "1"}, true},
		{"summary adds no source", append(pairs(4), "login.failed suppressed=40"), false},
		{"auth.log success clears nothing", append(pairs(5), success+" log_source=auth.log"), true},
		{"journal success clears", append(pairs(5), success), false},
	} {
		now := start
		e := NewEngine(clock(&now))
		for _, line := range tc.lines {
			e.Process("s1", wire(line), StaticContext{})
		}
		got := slices.Contains(ids(e.Process("s1", wire(success), StaticContext{})), "login.after_failures")
		if got != tc.want {
			t.Errorf("%s: fired %v", tc.name, got)
		}
	}
}

func TestTeaches(t *testing.T) {
	for line, want := range map[string]bool{
		"login.succeeded user=a":                     true,
		"login.succeeded user=a log_source=auth.log": false,
		"login.succeeded suppressed=2":               false,
	} {
		if Teaches(wire(line)) != want {
			t.Errorf("Teaches(%q) = %v", line, !want)
		}
	}
}

func TestRecentFailures(t *testing.T) {
	const success = "login.succeeded user=deploy method=password source_ip=192.0.2.1"
	for attrs, want := range map[string]bool{
		" recent_failures=5":                     true,
		" recent_failures=99999999":              true,
		" recent_failures=5 log_source=auth.log": true,
		" recent_failures=4":                     false,
		"":                                       false,
		" recent_failures=-9":                    false,
		" recent_failures=+9":                    false,
		" recent_failures=9.5":                   false,
		" recent_failures=0x9":                   false,
		" recent_failures=9abc":                  false,
		" recent_failures=99999999999999999999999999999": false,
	} {
		now := start
		got := ids(NewEngine(clock(&now)).Process("s1", wire(success+attrs), StaticContext{}))
		if slices.Contains(got, "login.after_failures") != want {
			t.Errorf("%q: got %q", attrs, got)
		}
	}
	// The hub's own count wins when it is larger.
	now := start
	e := NewEngine(clock(&now))
	for range 5 {
		e.Process("s1", wire("login.failed user=deploy method=password source_ip=192.0.2.1"), StaticContext{})
	}
	if !slices.Contains(ids(e.Process("s1", wire(success+" recent_failures=1"), StaticContext{})), "login.after_failures") {
		t.Error("own count ignored")
	}
}

func TestTrapLoginScoredOnce(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	ctx := StaticContext{TrapKeys: map[string]bool{fp: true}, TrapUsers: map[string]bool{"backupadm": true}}
	key := "login.failed user=root source_ip=192.0.2.1 method=publickey fingerprint=" + fp
	keyTrap := "trap.touched trap_id=k trap_kind=ssh_key method=login user=root source_ip=192.0.2.1 fingerprint=" + fp
	user := "login.failed user=backupadm source_ip=192.0.2.1"
	userTrap := "trap.touched trap_id=u trap_kind=user method=login user=backupadm source_ip=192.0.2.1"
	for _, tc := range []struct {
		name           string
		lines          []string
		entries, score int
	}{
		{"key", []string{key, keyTrap}, 2, 80},
		{"user, trap first", []string{userTrap, user}, 2, 80},
		{"two deeds", []string{key, keyTrap, user, userTrap}, 4, 160},
		{"trap file", []string{key, "trap.touched trap_id=f trap_kind=file method=open"}, 2, 160},
	} {
		now := start
		e, c := NewEngine(clock(&now)), NewCorrelator()
		var inc Incident
		for _, line := range tc.lines {
			for _, f := range e.Process("s1", wire(line), ctx) {
				inc, _ = c.Add(f)
			}
		}
		if len(inc.Timeline) != tc.entries || inc.Score != tc.score {
			t.Errorf("%s: %d entries, score %d", tc.name, len(inc.Timeline), inc.Score)
		}
	}
}
