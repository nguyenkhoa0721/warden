package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"warden/internal/policy"
)

type kind int

const (
	kString kind = iota
	kInteger
	kStrings
	kRules
)

// param is one argument of a tool: the single source of both its JSON schema
// and the check of what arrives.
type param struct {
	name, desc string
	kind       kind
	required   bool
	enum       []string
	pattern    string
	min, max   int // integer range; for strings and lists, max length
}

func str(name, desc string, max int) param {
	return param{name: name, desc: desc, kind: kString, max: max}
}

func integer(name, desc string, min, max int) param {
	return param{name: name, desc: desc, kind: kInteger, min: min, max: max}
}

func (p param) need() param                { p.required = true; return p }
func (p param) oneOf(v ...string) param    { p.enum = v; return p }
func (p param) matching(expr string) param { p.pattern = expr; return p }
func (p param) list(maxItems int) param    { p.kind, p.min = kStrings, maxItems; return p }
func object(props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "additionalProperties": false}
}

var endpointTypes = []string{"any", "server", "group", "cidr", "list"}

func ruleSchema() map[string]any {
	text := map[string]any{"type": "string", "maxLength": 200}
	endpoint := object(map[string]any{"type": map[string]any{"type": "string", "enum": endpointTypes}, "value": text})
	side := map[string]any{"type": "array", "minItems": 1, "maxItems": policy.MaxEndpoints, "items": endpoint}
	return object(map[string]any{"id": text, "name": text, "sources": side, "targets": side,
		"protocol": map[string]any{"type": "string", "enum": []string{"tcp", "udp"}}, "ports": text,
		"path": map[string]any{"type": "string", "enum": []string{"ip", "wireguard"}}, "locked": map[string]any{"type": "boolean"}})
}

func schema(params []param) map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, p := range params {
		v := map[string]any{"description": p.desc}
		switch p.kind {
		case kString:
			v["type"], v["maxLength"] = "string", p.max
			if p.required {
				v["minLength"] = 1
			}
			if p.enum != nil {
				v["enum"] = p.enum
			}
			if p.pattern != "" {
				v["pattern"] = p.pattern
			}
		case kInteger:
			v["type"], v["minimum"], v["maximum"] = "integer", p.min, p.max
		case kStrings:
			v["type"], v["maxItems"], v["items"] = "array", p.min, map[string]any{"type": "string", "maxLength": p.max}
			if p.required {
				v["minItems"] = 1
			}
		case kRules:
			v["type"], v["maxItems"], v["items"] = "array", p.max, ruleSchema()
		}
		props[p.name] = v
		if p.required {
			required = append(required, p.name)
		}
	}
	out := object(props)
	out["required"] = required
	return out
}

// args are checked arguments.
type args map[string]any

func (a args) str(name string) string { v, _ := a[name].(string); return v }

func (a args) num(name string, fallback int) int {
	if v, ok := a[name].(int); ok {
		return v
	}
	return fallback
}

// pick is the named arguments that were given, as parameters of an ops action.
func (a args) pick(names ...string) json.RawMessage {
	out := map[string]any{}
	for _, n := range names {
		if v, ok := a[n]; ok {
			out[n] = v
		}
	}
	raw, _ := json.Marshal(out)
	return raw
}

var errArguments = errors.New("invalid arguments")

func badArg(format string, v ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errArguments}, v...)...)
}

// text accepts valid UTF-8 of bounded length without control characters.
func text(v string, max int) bool {
	return utf8.ValidString(v) && utf8.RuneCountInString(v) <= max && strings.IndexFunc(v, unicode.IsControl) < 0
}

func strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// decodeArgs checks raw arguments against params. Error texts name only the
// tool's own parameters, never what the caller sent.
func decodeArgs(params []param, raw json.RawMessage) (args, error) {
	out := args{}
	var in map[string]json.RawMessage
	if len(bytes.TrimSpace(raw)) > 0 {
		if len(raw) > maxBody || strict(raw, &in) != nil {
			return nil, badArg("arguments must be one JSON object")
		}
	}
	for name := range in {
		if !slices.ContainsFunc(params, func(p param) bool { return p.name == name }) {
			return nil, badArg("unknown argument")
		}
	}
	for _, p := range params {
		v, ok := in[p.name]
		if !ok {
			if p.required {
				return nil, badArg("%s is required", p.name)
			}
			continue
		}
		if string(v) == "null" {
			return nil, badArg("%s must not be null", p.name)
		}
		switch p.kind {
		case kString:
			var s string
			if json.Unmarshal(v, &s) != nil || !text(s, p.max) || p.required && s == "" {
				return nil, badArg("%s must be a string of at most %d characters", p.name, p.max)
			}
			if p.enum != nil && !slices.Contains(p.enum, s) {
				return nil, badArg("%s must be one of %s", p.name, strings.Join(p.enum, ", "))
			}
			if p.pattern != "" && !regexp.MustCompile(p.pattern).MatchString(s) {
				return nil, badArg("%s has the wrong form", p.name)
			}
			out[p.name] = s
		case kInteger:
			var n int
			if json.Unmarshal(v, &n) != nil || n < p.min || n > p.max {
				return nil, badArg("%s must be an integer from %d to %d", p.name, p.min, p.max)
			}
			out[p.name] = n
		case kStrings:
			var list []string
			if json.Unmarshal(v, &list) != nil || len(list) > p.min || p.required && len(list) == 0 ||
				slices.ContainsFunc(list, func(s string) bool { return s == "" || !text(s, p.max) }) {
				return nil, badArg("%s must be a list of at most %d strings", p.name, p.min)
			}
			out[p.name] = list
		case kRules:
			var rules []policy.Rule
			if strict(v, &rules) != nil || len(rules) > p.max {
				return nil, badArg("%s must be a list of at most %d rules", p.name, p.max)
			}
			for _, r := range rules {
				fields := []string{r.ID, r.Name, r.Protocol, r.Ports, string(r.Path)}
				for _, e := range slices.Concat(r.Sources, r.Targets) {
					fields = append(fields, e.Value, string(e.Type))
				}
				if len(r.Sources) > policy.MaxEndpoints || len(r.Targets) > policy.MaxEndpoints ||
					slices.ContainsFunc(fields, func(s string) bool { return !text(s, 200) }) {
					return nil, badArg("%s holds a rule with a field that is too long or has control characters", p.name)
				}
			}
			out[p.name] = rules
		}
	}
	return out, nil
}
