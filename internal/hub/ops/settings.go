package ops

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"warden/internal/hub/detect"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
)

type settingKind int

const (
	kindText      settingKind = iota
	kindURL                   // "" or an http(s) address
	kindPort                  // 0 to 65535
	kindSwitch                // true or false
	kindClock                 // "" or "15:04"
	kindCIDRs                 // addresses and ranges, comma separated
	kindAdminSet              // the same, for who may reach SSH and is never banned
	kindPercent               // a metric alert's threshold
	kindOverrides             // JSON, thresholds of servers and groups
	kindSeverity              // "" or the least level a channel receives
)

// The widest range an administrator entry may be. A wider one would leave SSH
// open, and unbannable, to whole providers.
const (
	minAdminBits4 = 16
	minAdminBits6 = 48
	maxCIDRs      = 100
)

// settingSpec describes one setting the hub reads.
type settingSpec struct {
	kind   settingKind
	secret bool // stored encrypted and never read back
	stepUp bool // changing it needs the passkey again
	byHub  bool // written by the hub alone
}

// settingSpecs is every setting there is. The network and detect sections ask
// for the passkey whole: they decide who reaches the servers and whether they
// are protected.
var settingSpecs = map[string]settingSpec{
	"network.admin_cidrs":       {kind: kindAdminSet, stepUp: true},
	"network.mcp_cidrs":         {kind: kindCIDRs, stepUp: true},
	"network.cloudflare_cidrs":  {kind: kindCIDRs, stepUp: true, byHub: true},
	"detect.auto_freeze":        {kind: kindSwitch, stepUp: true},
	detect.SettingDiskPercent:   {kind: kindPercent, stepUp: true},
	detect.SettingMemoryPercent: {kind: kindPercent, stepUp: true},
	detect.SettingInodePercent:  {kind: kindPercent, stepUp: true},
	detect.SettingOverrides:     {kind: kindOverrides, stepUp: true},

	"alerts.telegram_min_severity": {kind: kindSeverity, stepUp: true},
	"alerts.slack_min_severity":    {kind: kindSeverity, stepUp: true},
	"alerts.webhook_min_severity":  {kind: kindSeverity, stepUp: true},
	"alerts.email_min_severity":    {kind: kindSeverity, stepUp: true},

	"alerts.telegram_bot_token": {secret: true, stepUp: true},
	"alerts.telegram_chat_id":   {stepUp: true},
	"alerts.slack_webhook_url":  {kind: kindURL, secret: true, stepUp: true},
	"alerts.webhook_url":        {kind: kindURL, secret: true, stepUp: true},
	"alerts.webhook_secret":     {secret: true, stepUp: true},
	"alerts.smtp_host":          {stepUp: true},
	"alerts.smtp_port":          {kind: kindPort, stepUp: true},
	"alerts.smtp_username":      {stepUp: true},
	"alerts.smtp_password":      {secret: true, stepUp: true},
	"alerts.email_to":           {stepUp: true},
	"alerts.quiet_start":        {kind: kindClock},
	"alerts.quiet_end":          {kind: kindClock},

	"integrations.coolify_url":        {kind: kindURL, stepUp: true},
	"integrations.coolify_token":      {secret: true, stepUp: true},
	"integrations.cloudflare_token":   {secret: true, stepUp: true},
	"integrations.cloudflare_zone_id": {},
}

// KnownSetting reports whether "section.key" is a setting of this hub.
func KnownSetting(name string) bool {
	_, ok := settingSpecs[name]
	return ok
}

// Settings is section to key to value. A secret reads back as {"set": true}.
type Settings map[string]map[string]any

// SettingNeedsStepUp says whether the API must ask for the passkey before the
// key is changed.
func SettingNeedsStepUp(section, key string) bool {
	return section == "network" || section == "detect" || settingSpecs[section+"."+key].stepUp
}

// Settings returns the hub's settings.
func (s *Service) Settings(ctx context.Context, a Actor) (Settings, error) {
	if err := person(a, store.RoleOwner); err != nil {
		return nil, err
	}
	list, err := s.store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out := Settings{}
	for _, x := range list {
		spec, known := settingSpecs[x.Key]
		if !known {
			continue
		}
		var value any
		switch {
		case x.Secret || spec.secret:
			value = map[string]bool{"set": true}
		case spec.kind == kindCIDRs || spec.kind == kindAdminSet:
			var cidrs []string
			if json.Unmarshal(x.Value, &cidrs) != nil {
				continue
			}
			value = strings.Join(cidrs, ", ")
		default:
			value = settingValue(x.Value)
		}
		section, key, _ := strings.Cut(x.Key, ".")
		if out[section] == nil {
			out[section] = map[string]any{}
		}
		out[section][key] = value
	}
	return out, nil
}

// settingValue reads a stored number or switch; anything else is text.
func settingValue(raw []byte) any {
	var v any
	if json.Unmarshal(raw, &v) == nil {
		switch v.(type) {
		case bool, float64:
			return v
		}
	}
	return string(raw)
}

// encode checks a value and returns the bytes to store.
func (spec settingSpec) encode(value any) ([]byte, error) {
	text, isText := value.(string)
	switch spec.kind {
	case kindSwitch:
		switch value {
		case true, "true":
			return []byte("true"), nil
		case false, "false":
			return []byte("false"), nil
		}
		return nil, invalid("Only true or false is accepted")
	case kindPort:
		n, ok := value.(float64)
		if i, isInt := value.(int); isInt {
			n, ok = float64(i), true
		}
		if !ok || n < 0 || n > 65535 || n != float64(int(n)) {
			return nil, invalid("Port is not valid")
		}
		return json.Marshal(int(n))
	case kindPercent:
		n, ok := value.(float64)
		switch v := value.(type) {
		case int:
			n, ok = float64(v), true
		case string:
			i, err := strconv.Atoi(v)
			n, ok = float64(i), err == nil
		}
		if !ok || n < detect.MinPercent || n > detect.MaxPercent || n != float64(int(n)) {
			return nil, invalid("A threshold is a whole number from %d to %d", detect.MinPercent, detect.MaxPercent)
		}
		return json.Marshal(int(n))
	case kindOverrides:
		if !isText {
			return nil, invalid("Value is not valid")
		}
		list, err := detect.ParseOverrides(text)
		if err != nil {
			return nil, invalid("Threshold overrides are not valid: %s", err)
		}
		if list == nil {
			list = []detect.Override{}
		}
		return json.Marshal(list)
	}
	if !isText || len(text) > 4096 {
		return nil, invalid("Value is not valid")
	}
	switch spec.kind {
	case kindSeverity:
		if !slices.Contains([]string{"", "info", "warning", "critical"}, text) {
			return nil, invalid("Level must be info, warning or critical")
		}
	case kindCIDRs, kindAdminSet:
		return encodeCIDRs(text, spec.kind == kindAdminSet)
	case kindClock:
		if _, err := time.Parse("15:04", text); err != nil && text != "" {
			return nil, invalid("Time must look like 22:00")
		}
	}
	// A line break would add headers to a mail or a request.
	if strings.ContainsFunc(text, unicode.IsControl) {
		return nil, invalid("Value contains control characters")
	}
	if spec.kind == kindURL && text != "" {
		u, err := url.Parse(text)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || !spec.secret && u.User != nil {
			return nil, invalid("Address is not valid")
		}
	}
	return []byte(text), nil
}

func encodeCIDRs(text string, admin bool) ([]byte, error) {
	list := []string{}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		p, err := gateway.ParsePrefix(f)
		if err != nil || p.Bits() < 8 || len(list) >= maxCIDRs {
			return nil, invalid("Address range %q is not valid", clean(f, 50))
		}
		if admin && (p.Addr().Is4() && p.Bits() < minAdminBits4 || p.Addr().Is6() && p.Bits() < minAdminBits6) {
			return nil, invalid("Admin range %q is too wide: the widest allowed is /%d for IPv4 and /%d for IPv6",
				clean(f, 50), minAdminBits4, minAdminBits6)
		}
		list = append(list, p.String())
	}
	return json.Marshal(list)
}

// SetSettings changes settings and returns what the person should know about
// the change. The API must have run the passkey step-up when SettingNeedsStepUp
// says so for any of them.
func (s *Service) SetSettings(ctx context.Context, a Actor, in Settings) ([]string, error) {
	if err := s.change(ctx, a, store.RoleOwner); err != nil {
		return nil, err
	}
	type write struct {
		key    string
		value  []byte
		secret bool
	}
	var writes []write
	var warnings []string
	for _, section := range slices.Sorted(maps.Keys(in)) {
		for _, key := range slices.Sorted(maps.Keys(in[section])) {
			name := section + "." + key
			spec, known := settingSpecs[name]
			if !known {
				return nil, invalid("No setting %q", clean(name, 80))
			}
			if spec.byHub {
				return nil, forbidden("The hub writes this setting itself")
			}
			// What was read back for a secret is not a new value.
			if _, placeholder := in[section][key].(map[string]any); placeholder {
				continue
			}
			value, err := spec.encode(in[section][key])
			if err != nil {
				return nil, err
			}
			if spec.kind == kindAdminSet && a.Addr.IsValid() && !listed(value, a.Addr) {
				warnings = append(warnings, "The address you are using ("+a.Addr.Unmap().String()+
					") is not in the new admin address list")
			}
			writes = append(writes, write{name, value, spec.secret})
		}
	}
	var names []string
	for _, w := range writes {
		names = append(names, w.key)
	}
	if err := s.audit(ctx, a, "settings.set", strings.Join(names, ","), ""); err != nil {
		return nil, err
	}
	var errs []error
	for _, w := range writes {
		if w.secret && len(w.value) == 0 {
			// Removed, not kept as an empty one that would read back as set.
			if err := s.store.DeleteSetting(ctx, w.key); !errors.Is(err, store.ErrNotFound) {
				errs = append(errs, lookup(err))
			}
			continue
		}
		set := s.store.SetSetting
		if w.secret {
			set = s.store.SetSecret
		}
		errs = append(errs, lookup(set(ctx, w.key, w.value)))
	}
	return warnings, errors.Join(errs...)
}

// listed reports whether an encoded CIDR list holds the address.
func listed(encoded []byte, a netip.Addr) bool {
	var list []string
	if json.Unmarshal(encoded, &list) != nil {
		return false
	}
	return slices.ContainsFunc(list, func(s string) bool {
		p, err := netip.ParsePrefix(s)
		return err == nil && p.Contains(a.Unmap())
	})
}
