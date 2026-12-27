// Package login turns sshd, sudo and su log lines into login events.
//
// Attackers choose the user names that appear in these lines, so every pattern
// is anchored on the text the program itself writes around them.
package login

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

// Attribute keys only login events set.
const (
	AttrCA        = "ca_fingerprint"
	AttrTarget    = "target_user"
	AttrResult    = "result"     // "denied" on a refused sudo
	AttrAmbiguous = "ambiguous"  // "true" when the source could be forged and was left out
	AttrLogSource = "log_source" // "auth.log": any local user can write there
)

// Programs whose lines are parsed.
const (
	ProgramSSHD = "sshd"
	ProgramSudo = "sudo"
	ProgramSu   = "su"
)

// A line this long may have been cut by the logger, which would let a padded
// user name end it wherever the attacker likes.
const truncationRisk = 1000

var (
	// A real account name has no spaces, and everything after it is sshd's own.
	accepted = regexp.MustCompile(`^Accepted (password|publickey|keyboard-interactive(?:/pam)?|hostbased|gssapi-with-mic|gssapi-keyex) for (\S+) from (\S+) port (\d{1,5}) ssh2(?:: (.+))?$`)
	failed   = regexp.MustCompile(`^Failed (password|publickey|keyboard-interactive(?:/pam)?|hostbased|none|gssapi-with-mic) for (invalid user )?(.*)$`)
	invalid  = regexp.MustCompile(`^Invalid user (.*)$`)
	// " from ADDRESS port N", wherever it occurs.
	source   = regexp.MustCompile(` from ([0-9A-Fa-f.:]+(?:%[\w.-]+)?) port (\d{1,5})`)
	plainKey = regexp.MustCompile(`^([A-Z0-9-]+) (SHA256:[A-Za-z0-9+/]{43})$`)
	certKey  = regexp.MustCompile(`^([A-Z0-9-]+-CERT) (SHA256:[A-Za-z0-9+/]{43}) ID (.*) \(serial \d+\) CA [A-Z0-9-]+ (SHA256:[A-Za-z0-9+/]{43})$`)

	sessionClosed = regexp.MustCompile(`^pam_unix\((sshd|su|su-l):session\): session closed for user ([^\s(]+)$`)
	suOpened      = regexp.MustCompile(`^pam_unix\((?:su|su-l):session\): session opened for user ([^\s(]+)(?:\(uid=\d+\))? by ([^\s(]*)\(uid=(\d+)\)$`)
	suFailed      = regexp.MustCompile(`^FAILED SU \(to (\S+)\) (\S+) on \S+$`)
	sudoLine      = regexp.MustCompile(`^\s*(\S+) : (.*)$`)
	sudoUser      = regexp.MustCompile(`(?:^| ; )USER=(\S+) ; `)
)

// Parse returns the event a message from program stands for, or nil. The
// caller is responsible for knowing that the program really wrote it.
func Parse(program, message string) *wardenv1.Event {
	switch program {
	case ProgramSSHD:
		return parseSSHD(message)
	case ProgramSudo:
		return parseSudo(message)
	case ProgramSu:
		return parseSu(message)
	}
	return nil
}

func parseSSHD(msg string) *wardenv1.Event {
	if m := accepted.FindStringSubmatch(msg); m != nil {
		ip, port, ok := address(m[3], m[4])
		if !ok {
			return nil
		}
		attrs := map[string]string{core.AttrUser: m[2], core.AttrSourceIP: ip, core.AttrPort: port}
		setMethod(attrs, m[1])
		keyAttrs(attrs, m[5])
		return watch.Info(core.EventLoginSucceeded, m[2], attrs)
	}
	if m := failed.FindStringSubmatch(msg); m != nil {
		// Clients ask with "none" before they try anything, so at LogLevel
		// VERBOSE every good login has such a line.
		if m[1] == "none" {
			return nil
		}
		return refused(msg, m[1], m[2] != "", m[3], true)
	}
	if m := invalid.FindStringSubmatch(msg); m != nil {
		return refused(msg, "", true, m[1], false)
	}
	if m := sessionClosed.FindStringSubmatch(msg); m != nil && m[1] == ProgramSSHD {
		return watch.Info(core.EventLoginEnded, m[2], map[string]string{core.AttrUser: m[2], core.AttrMethod: "ssh"})
	}
	return nil
}

// refused parses "<user> from <ip> port <n>[ ssh2[: <key>]]", where the user,
// and for keys also the certificate ID, are the attacker's choice.
func refused(msg, method string, unknown bool, rest string, ssh2 bool) *wardenv1.Event {
	// The user name may hold a whole fake suffix, so sshd's is the last one.
	all := source.FindAllStringSubmatchIndex(rest, -1)
	if all == nil {
		return nil
	}
	m := all[len(all)-1]
	user, tail := rest[:m[0]], rest[m[1]:]
	keyed := method == "publickey" || method == "hostbased"
	key := ""
	switch {
	case !ssh2:
		if tail != "" {
			return nil
		}
	case tail == " ssh2":
	case keyed && strings.HasPrefix(tail, " ssh2: "):
		key = tail[len(" ssh2: "):]
	default:
		// Text after the last suffix: a certificate ID that contains one.
		if !keyed {
			return nil
		}
		all = all[:0]
	}
	attrs := map[string]string{}
	setMethod(attrs, method)
	if unknown {
		attrs["invalid_user"] = "true"
	}
	// With a certificate, text following the real suffix is also the
	// attacker's. A plain key at the very end is sshd's own, since a certificate
	// line always ends with its CA.
	ambiguous := len(msg) >= truncationRisk || keyed && len(all) != 1 && !plainKey.MatchString(key)
	if ambiguous {
		attrs[AttrAmbiguous] = "true"
		first := source.FindStringIndex(rest)
		user = rest[:first[0]]
	} else {
		ip, port, ok := address(rest[m[2]:m[3]], rest[m[4]:m[5]])
		if !ok {
			return nil
		}
		attrs[core.AttrSourceIP], attrs[core.AttrPort] = ip, port
		keyAttrs(attrs, key)
	}
	attrs[core.AttrUser] = user
	return watch.Info(core.EventLoginFailed, user, attrs)
}

// setMethod records how someone tried to get in. A bare "Invalid user" line
// has no method.
func setMethod(attrs map[string]string, method string) {
	if method = strings.TrimSuffix(method, "/pam"); method != "" {
		attrs[core.AttrMethod] = method
	}
}

func keyAttrs(attrs map[string]string, key string) {
	if m := plainKey.FindStringSubmatch(key); m != nil {
		attrs[core.AttrFingerprint] = m[2]
	} else if m := certKey.FindStringSubmatch(key); m != nil {
		attrs[core.AttrFingerprint], attrs[core.AttrCertKeyID], attrs[AttrCA] = m[2], m[3], m[4]
		// An empty ID must still mark the login as made with a certificate.
		if m[3] == "" {
			attrs[core.AttrCertKeyID] = "(empty)"
		}
	}
}

func address(ip, port string) (string, string, bool) {
	a, err := netip.ParseAddr(ip)
	n, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || perr != nil {
		return "", "", false
	}
	return a.Unmap().String(), strconv.FormatUint(n, 10), true
}

func parseSudo(msg string) *wardenv1.Event {
	m := sudoLine.FindStringSubmatch(msg)
	if m == nil {
		return nil
	}
	head, command, ok := strings.Cut(m[2], "COMMAND=")
	if !ok {
		return nil
	}
	attrs := map[string]string{core.AttrUser: m[1], core.AttrCommand: watch.Redact(command)}
	// The working directory comes before USER= and can imitate it.
	if users := sudoUser.FindAllStringSubmatch(head, -1); users != nil {
		attrs[AttrTarget] = users[len(users)-1][1]
	}
	if !strings.HasPrefix(head, "TTY=") && !strings.HasPrefix(head, "PWD=") {
		attrs[AttrResult] = "denied"
	}
	return watch.Info(core.EventSudo, m[1], attrs)
}

func parseSu(msg string) *wardenv1.Event {
	if m := suOpened.FindStringSubmatch(msg); m != nil {
		by := m[2]
		if by == "" {
			by = "uid:" + m[3]
		}
		return watch.Info(core.EventLoginSucceeded, m[1], map[string]string{core.AttrUser: m[1], core.AttrParent: by, core.AttrMethod: ProgramSu})
	}
	if m := suFailed.FindStringSubmatch(msg); m != nil {
		return watch.Info(core.EventLoginFailed, m[1], map[string]string{core.AttrUser: m[1], core.AttrParent: m[2], core.AttrMethod: ProgramSu})
	}
	if m := sessionClosed.FindStringSubmatch(msg); m != nil && m[1] != ProgramSSHD {
		return watch.Info(core.EventLoginEnded, m[2], map[string]string{core.AttrUser: m[2], core.AttrMethod: ProgramSu})
	}
	return nil
}
