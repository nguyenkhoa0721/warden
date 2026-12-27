package collect

import (
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxCommandBytes is the most bytes a redacted command line has.
const MaxCommandBytes = 256

const (
	mask          = "***"
	maxArgBytes   = 4096
	maxLineBytes  = 8192
	maxTokenDepth = 2
)

// A name that suggests the value next to it is a credential. Redacting too
// much costs a little context; redacting too little leaks a password.
const sensitive = `(?:pass|pwd|token|secret|key|cred|auth|cookie|bearer|signature|salt)`

var (
	// name=value, name:value, "name":value, ?name=value
	assignment  = regexp.MustCompile(`(?is)` + sensitive + `[\w.\[\]-]*["']?\s*(?:=|:)\s*`)
	sensitiveRe = regexp.MustCompile(`(?i)` + sensitive)
	urlUser     = regexp.MustCompile(`://(?:[^\s/"']*:[^\s"']*|[^\s/"'@]*)@`)
	dsnUser     = regexp.MustCompile(`^[\w.%+-]+:[^\s@]*@((?:tcp|udp|unix)\(|[\w.-]+(?::\d+)?(?:/|$))`)
	webhook     = regexp.MustCompile(`((?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/)[^\s"']+`)
	tokenShape  = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{16,}|github_pat_\w{20,}|glpat-[\w-]{20,}|` +
		`sk-[\w-]{16,}|xox[abeprs]-[A-Za-z0-9-]{10,}|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{35}|` +
		`eyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]*|\d{8,10}:[\w-]{35}`)
	privateKey = regexp.MustCompile(`(?s)-----BEGIN[A-Z ]*PRIVATE KEY.*`)
)

// Words after which the next word is the secret.
var bareKeywords = map[string]bool{
	"password": true, "passwd": true, "requirepass": true, "masterauth": true,
	"auth": true, "bearer": true, "basic": true, "token": true, "secret": true,
}

// shortFlags lists, per program, the one-letter options that carry a secret
// and that no name would give away.
var shortFlags = map[string]string{
	"mysql": "p", "mysqldump": "p", "mysqladmin": "p", "mariadb": "p", "mariadb-dump": "p",
	"mongo": "p", "mongosh": "p", "mongodump": "p", "mongorestore": "p",
	"sshpass": "p", "redis-cli": "a", "valkey-cli": "a", "curl": "uUb", "wget": "",
	"zip": "P", "unzip": "P", "7z": "p", "7za": "p", "ssh-keygen": "NP",
	"ldapsearch": "w", "ldapmodify": "w", "smbclient": "U",
}

// Only secret for these programs after a "login" argument.
var loginPrograms = map[string]bool{"docker": true, "podman": true, "nerdctl": true, "helm": true, "crane": true, "skopeo": true}

// RedactArgs joins a command line with spaces, masks what looks like a
// credential, removes control characters and cuts the result to
// MaxCommandBytes.
func RedactArgs(args []string) string {
	r := redactor{}
	total := 0
	for _, a := range args {
		if total >= maxLineBytes {
			break
		}
		if len(a) > maxArgBytes {
			a = a[:maxArgBytes]
		}
		total += len(a) + 1
		r.arg(a, 0)
	}
	return finish(r.out.String())
}

// RedactLine does the same for a line of text such as a crontab entry or a
// unit's ExecStart, where words are separated by spaces and quotes.
func RedactLine(line string) string {
	if len(line) > maxLineBytes {
		line = line[:maxLineBytes]
	}
	r := redactor{}
	for _, w := range splitWords(line) {
		r.arg(w, 1)
	}
	return finish(r.out.String())
}

type redactor struct {
	out     strings.Builder
	pending bool // the next word is a secret
	short   string
	login   bool // a program whose -p is secret after "login"
}

func (r *redactor) emit(w string) {
	w = urlUser.ReplaceAllString(w, "://"+mask+"@")
	w = dsnUser.ReplaceAllString(w, mask+"@${1}")
	w = webhook.ReplaceAllString(w, "${1}"+mask)
	w = tokenShape.ReplaceAllString(w, mask)
	if r.out.Len() > 0 {
		r.out.WriteByte(' ')
	}
	r.out.WriteString(w)
}

func (r *redactor) arg(a string, depth int) {
	isFlag := strings.HasPrefix(a, "-")
	// Before splitting into words: a key spans many of them.
	a = privateKey.ReplaceAllString(a, mask)
	if r.pending {
		switch {
		case isFlag && sensitiveRe.MatchString(a):
			// "--use-token --password x": the second flag has its own value.
		case isScheme(a):
			r.emit(a)
			return
		default:
			r.pending = false
			r.emit(mask)
			return
		}
		r.pending = false
	}

	// A name and its value in one argument, including values with spaces.
	if loc := assignment.FindStringIndex(a); loc != nil {
		prefix := a[:loc[1]]
		if !strings.ContainsFunc(strings.TrimRightFunc(prefix, unicode.IsSpace), unicode.IsSpace) {
			value := strings.TrimSpace(a[loc[1]:])
			if value == "" || isScheme(value) {
				r.pending = true
				r.emit(a)
				return
			}
			r.emit(prefix + mask)
			return
		}
	}

	if depth < maxTokenDepth && strings.ContainsAny(a, " \t\r\n\"'") {
		for _, w := range splitWords(a) {
			r.arg(w, depth+1)
		}
		return
	}

	base := path.Base(a)
	if flags, ok := shortFlags[base]; ok {
		r.short += flags
	}
	if loginPrograms[base] {
		r.login = true
	}
	lower := strings.ToLower(a)
	if lower == "login" && r.login {
		r.short += "p"
	}

	switch {
	case isFlag && len(a) >= 2 && a[1] != '-' && strings.IndexByte(r.short, a[1]) >= 0:
		if len(a) == 2 {
			r.pending = true
			r.emit(a)
		} else {
			r.emit(a[:2] + mask)
		}
		return
	case (lower == "--user" || lower == "--proxy-user") && strings.IndexByte(r.short, 'u') >= 0:
		r.pending = true
	case isFlag && sensitiveRe.MatchString(a):
		r.pending = true
	case bareKeywords[lower]:
		r.pending = true
	case lower == "by" && strings.HasSuffix(strings.ToLower(r.out.String()), "identified"):
		r.pending = true
	}
	r.emit(a)
}

func isScheme(s string) bool {
	switch strings.ToLower(s) {
	case "bearer", "basic", "token", "apikey", "digest":
		return true
	}
	return false
}

// splitWords splits on spaces and command separators, keeping quoted text
// together and dropping the quotes.
func splitWords(s string) []string {
	var words []string
	var b strings.Builder
	var quote rune
	flush := func() {
		if b.Len() > 0 {
			words = append(words, b.String())
			b.Reset()
		}
	}
	for _, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteRune(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case unicode.IsSpace(c):
			flush()
		default:
			b.WriteRune(c)
		}
	}
	flush()
	return words
}

// finish makes s safe to store and display, then applies the length limit.
func finish(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, s)
	if len(s) <= MaxCommandBytes {
		return s
	}
	cut := MaxCommandBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
