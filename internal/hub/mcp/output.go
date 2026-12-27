package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Bounds of one tool result.
const (
	maxResult    = 256 << 10
	maxList      = 100
	maxRules     = 500 // a proposal needs the whole table
	maxKeys      = 64
	maxDepth     = 10
	maxArguments = 500
)

var errTooLarge = errors.New("the result is too large; ask for a smaller limit")

// Every string of a result is server data unless its key is one the hub fills
// with identifiers, times or enumerations and the value looks like one. A field
// added to ops therefore starts out untrusted.
var tokenKeys = map[string]bool{}

func init() {
	for _, k := range strings.Fields(`id operation_id server_id server_ids group_ids relay_id incident_id observing_server_ids
		rule_id from to at opened_at updated_at created_at expires_at last_seen_at next_cursor status severity level action
		firewall_mode appsec_mode mesh_ip protocol ports path route result kind type value cidr`) {
		tokenKeys[k] = true
	}
}

// Names people typed into Warden.
var personKeys = map[string]bool{"server_name": true, "client_name": true}

// Objects whose every value was reported by a server.
var foreignKeys = map[string]bool{"untrusted": true, "host": true, "params": true}

var (
	tokenValue = regexp.MustCompile(`^[A-Za-z0-9_.:+,/-]{0,64}$`)
	keyName    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
)

type shaper struct {
	keep      []string
	maxText   int
	truncated bool
}

// render turns an ops value into bounded JSON in which server data appears only
// under "untrusted" keys.
func render(value any, keep []string) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode result: %w", err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var tree any
	if err := d.Decode(&tree); err != nil {
		return nil, fmt.Errorf("decode result: %w", err)
	}
	// Shorter strings first; dropping items would break the paging cursors.
	for _, n := range []int{500, 150, 40} {
		sh := &shaper{keep: keep, maxText: n}
		out := sh.shape(tree, "", "", 0)
		if m, ok := out.(map[string]any); ok && sh.truncated {
			m["truncated"] = true
		}
		b, err := json.Marshal(out)
		if err != nil {
			return nil, fmt.Errorf("encode result: %w", err)
		}
		if len(b) <= maxResult {
			return b, nil
		}
	}
	return nil, errTooLarge
}

func (sh *shaper) list(v []any, key string) []any {
	most := maxList
	if key == "rules" {
		most = maxRules
	}
	if len(v) > most {
		v, sh.truncated = v[:most], true
	}
	return v
}

func (sh *shaper) trusted(key, path, value string) bool {
	if slices.Contains(sh.keep, path) || personKeys[key] {
		return true
	}
	return tokenKeys[key] && tokenValue.MatchString(value)
}

// shape copies a value outside any untrusted object.
func (sh *shaper) shape(v any, key, path string, depth int) any {
	if depth > maxDepth {
		sh.truncated = true
		return nil
	}
	switch v := v.(type) {
	case []any:
		out := []any{}
		for _, item := range sh.list(v, key) {
			out = append(out, sh.shape(item, key, path, depth+1))
		}
		return out
	case string:
		// Reached only for a string that is itself the result or an item of a
		// mixed list; neither is a field the hub vouches for.
		return map[string]any{"untrusted": scrub(v, sh.maxText)}
	case map[string]any:
		out, foreign := map[string]any{}, map[string]any{}
		for k, child := range v {
			at := k
			if path != "" {
				at = path + "." + k
			}
			switch {
			case k == "untrusted":
				if m, ok := child.(map[string]any); ok {
					for name, value := range m {
						sh.put(foreign, name, value, depth)
					}
				}
			case foreignKeys[k] || !keyName.MatchString(k):
				sh.put(foreign, k, child, depth)
			default:
				switch c := child.(type) {
				case string:
					if sh.trusted(k, at, c) {
						out[k] = scrub(c, sh.maxText)
					} else {
						sh.put(foreign, k, c, depth)
					}
				case []any:
					if slices.ContainsFunc(c, func(x any) bool { s, ok := x.(string); return ok && !sh.trusted(k, at, s) }) {
						sh.put(foreign, k, c, depth)
					} else if len(c) > 0 && isString(c[0]) {
						out[k] = sh.list(c, k)
					} else {
						out[k] = sh.shape(c, k, at, depth+1)
					}
				case map[string]any:
					out[k] = sh.shape(c, k, at, depth+1)
				default:
					out[k] = c
				}
			}
		}
		if len(foreign) > 0 {
			out["untrusted"] = foreign
		}
		return out
	}
	return v
}

func isString(v any) bool { _, ok := v.(string); return ok }

// put adds server data to an untrusted object.
func (sh *shaper) put(into map[string]any, key string, v any, depth int) {
	if len(into) >= maxKeys {
		sh.truncated = true
		return
	}
	k := scrub(key, 64)
	if sensitiveKey.MatchString(k) {
		into[k] = redacted
		return
	}
	into[k] = sh.foreign(v, depth+1)
}

// foreign sanitizes a value that stays inside an untrusted object.
func (sh *shaper) foreign(v any, depth int) any {
	if depth > maxDepth {
		sh.truncated = true
		return nil
	}
	switch v := v.(type) {
	case string:
		return scrub(v, sh.maxText)
	case []any:
		out := []any{}
		for _, item := range sh.list(v, "") {
			out = append(out, sh.foreign(item, depth+1))
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, child := range v {
			sh.put(out, k, child, depth)
		}
		return out
	}
	return v
}

const redacted = "[redacted]"

var sensitiveKey = regexp.MustCompile(`(?i)^.{0,40}(password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|cookie)$`)

var secrets = []struct {
	pattern     *regexp.Regexp
	replacement string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*`), redacted},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 " + redacted},
	{regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)[a-z0-9_]*["']?\s*[:=]\s*["']?)[^\s"'&;,]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)(--(?:password|passwd|token|secret|api-key)[= ]+)\S+`), "${1}" + redacted},
	{regexp.MustCompile(`://[^/\s:@]*:[^/\s@]+@`), "://" + redacted + "@"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), redacted},
	{regexp.MustCompile(`\b(gh[pousr]_|github_pat_|sk-|xox[abprs]-)[A-Za-z0-9_-]{16,}`), redacted},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redacted},
}

func redact(v string) string {
	for _, s := range secrets {
		v = s.pattern.ReplaceAllString(v, s.replacement)
	}
	return v
}

// scrub removes control and invisible characters, which can hide text from the
// person or smuggle it to a model, then removes secrets and limits the length.
func scrub(v string, n int) string {
	// Bound the work before matching patterns on it. A secret that starts in
	// what is kept still has room to be recognised.
	if most := 4*n + 512; len(v) > most {
		v = v[:most]
	}
	v = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point):
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, "?"))
	v = redact(v)
	if r := []rune(v); len(r) > n {
		v = string(r[:n]) + "…"
	}
	return v
}

// redactArguments is what the call log keeps of the arguments.
func redactArguments(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var tree any
	if json.Unmarshal(raw, &tree) != nil {
		return "[unreadable]"
	}
	sh := &shaper{maxText: 200}
	b, err := json.Marshal(sh.foreign(tree, 0))
	if err != nil {
		return "[unreadable]"
	}
	if r := []rune(string(b)); len(r) > maxArguments {
		return string(r[:maxArguments])
	}
	return string(b)
}
