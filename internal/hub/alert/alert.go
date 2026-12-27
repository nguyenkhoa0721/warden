// Package alert delivers alerts to Telegram, Slack, email and a signed
// webhook.
//
// Titles, bodies and fields may hold text an attacker wrote. It is cleaned and
// cut to size here, and each channel puts it where its client will neither
// interpret markup nor make links of it.
package alert

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Severity orders alerts.
type Severity int

// Severities, lowest first. Critical alerts ignore quiet hours and must reach
// two channels when two exist.
const (
	Info Severity = iota + 1
	Warning
	Critical
)

// String returns the lower case name.
func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	case Critical:
		return "critical"
	}
	return "unknown"
}

// Field is one labelled value of an alert.
type Field struct {
	Name  string
	Value string
}

// Alert is something to tell people about.
type Alert struct {
	Severity Severity
	Key      string // alerts with the same key and severity are merged; empty means title and body
	Title    string
	Body     string
	Fields   []Field
	Path     string // path on the hub, for example "/incidents/inc_1"
	At       time.Time
}

// Message is a cleaned alert as a channel receives it. Title, Body and Fields
// are still untrusted text: they hold no control characters but may hold
// markup and addresses.
type Message struct {
	ID       string
	Severity Severity
	Title    string
	Body     string
	Fields   []Field
	Link     string // on the hub's own origin, or empty
	At       time.Time
	Repeats  int // alerts merged into this one since the last delivery
}

// Channel is one way of delivering messages. Errors must not carry secrets.
type Channel interface {
	Name() string
	Send(ctx context.Context, m Message) error
}

// Limits on the parts of a message, in characters.
const (
	maxTitle      = 200
	maxBody       = 1500
	maxFields     = 12
	maxFieldName  = 64
	maxFieldValue = 300
	maxText       = 3000
)

// clean makes control and formatting characters harmless, including the ones
// that reorder or hide text, and cuts to limit characters.
func clean(s string, limit int, multiline bool) string {
	if len(s) > 4*limit {
		s = s[:4*limit]
	}
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '\n' && multiline:
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029':
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			r = '?'
		}
		if n == limit-1 && utf8.RuneCountInString(s) > limit {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

var domainDot = regexp.MustCompile(`([\p{L}\p{N}_-])\.(\p{L}{2})`)

// defang rewrites addresses so that a client does not turn them into links,
// for places where the text cannot be put in a code block.
func defang(s string) string {
	s = strings.ReplaceAll(s, "://", "[://]")
	s = strings.ReplaceAll(s, "@", "[at]")
	// Twice, because matches in "a.bc.de" overlap.
	s = domainDot.ReplaceAllString(s, "$1[.]$2")
	return domainDot.ReplaceAllString(s, "$1[.]$2")
}

// text lays out the untrusted part of a message as plain lines.
func (m Message) text() string {
	var b strings.Builder
	b.WriteString(m.Title)
	if m.Body != "" {
		b.WriteString("\n\n" + m.Body)
	}
	for i, f := range m.Fields {
		if i == 0 {
			b.WriteString("\n")
		}
		b.WriteString("\n" + f.Name + ": " + f.Value)
	}
	r := []rune(b.String())
	if len(r) > maxText {
		r = append(r[:maxText-1], '…')
	}
	return string(r)
}

// link joins a path to the hub's origin. Anything that could name another host
// gives no link.
func link(origin, path string) string {
	if len(path) > 512 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return ""
	}
	for _, r := range path {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune("\\<>|\"'`", r) {
			return ""
		}
	}
	u, err := url.Parse(origin + path)
	if err != nil || u.Scheme+"://"+u.Host != origin || u.User != nil {
		return ""
	}
	return u.String()
}
