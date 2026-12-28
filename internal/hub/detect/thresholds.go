package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// The settings that move the fixed thresholds of metric alerts.
const (
	SettingDiskPercent   = "detect.disk_percent"
	SettingMemoryPercent = "detect.memory_percent"
	SettingInodePercent  = "detect.inode_percent"
	SettingOverrides     = "detect.overrides"
)

// The accepted range of a threshold.
const (
	MinPercent = 50
	MaxPercent = 99
)

// MaxOverrides bounds the list of per server and per group thresholds, and
// MaxOverridesBytes its text.
const (
	MaxOverrides      = 200
	MaxOverridesBytes = 32 << 10
)

// Thresholds are the percentages above which a server raises an alert. A zero
// field means the default.
type Thresholds struct {
	Disk, Memory, Inode int
}

// DefaultThresholds are those of SPEC 5.2.
func DefaultThresholds() Thresholds { return Thresholds{Disk: 85, Memory: 90, Inode: 85} }

func (t Thresholds) filled() Thresholds {
	d := DefaultThresholds()
	for _, f := range []struct{ v, d *int }{{&t.Disk, &d.Disk}, {&t.Memory, &d.Memory}, {&t.Inode, &d.Inode}} {
		if *f.v < MinPercent || *f.v > MaxPercent {
			*f.v = *f.d
		}
	}
	return t
}

// Override changes the thresholds of one server or of a group's servers.
type Override struct {
	Scope  string `json:"scope"` // "server" or "group"
	ID     string `json:"id"`
	Disk   *int   `json:"disk_percent,omitempty"`
	Memory *int   `json:"memory_percent,omitempty"`
	Inode  *int   `json:"inode_percent,omitempty"`
}

var overrideID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ParseOverrides reads the stored or entered list strictly. "" is no override.
func ParseOverrides(text string) ([]Override, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	if len(text) > MaxOverridesBytes {
		return nil, errors.New("the list is too long")
	}
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	var list []Override
	if err := d.Decode(&list); err != nil {
		return nil, errors.New("it must be a JSON list of thresholds")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("there is text after the list")
	}
	if len(list) > MaxOverrides {
		return nil, fmt.Errorf("at most %d entries are accepted", MaxOverrides)
	}
	seen := map[[2]string]bool{}
	for _, o := range list {
		if o.Scope != "server" && o.Scope != "group" || !overrideID.MatchString(o.ID) {
			return nil, errors.New(`each entry needs a scope, "server" or "group", and an ID`)
		}
		if seen[[2]string{o.Scope, o.ID}] {
			return nil, errors.New("an entry is repeated")
		}
		seen[[2]string{o.Scope, o.ID}] = true
		for _, v := range []*int{o.Disk, o.Memory, o.Inode} {
			if v != nil && (*v < MinPercent || *v > MaxPercent) {
				return nil, fmt.Errorf("percentages are from %d to %d", MinPercent, MaxPercent)
			}
		}
	}
	return list, nil
}

// Resolve returns a server's thresholds. Each percentage is decided on its own:
// the server's override, else the lowest of its groups', else base.
func Resolve(base Thresholds, list []Override, serverID string, groupIDs []string) Thresholds {
	out := base.filled()
	pick := func(value *int, field func(Override) *int) {
		var own, group *int
		for _, o := range list {
			v := field(o)
			switch {
			case v == nil:
			case o.Scope == "server" && o.ID == serverID:
				own = v
			case o.Scope == "group" && slices.Contains(groupIDs, o.ID) && (group == nil || *v < *group):
				group = v
			}
		}
		if own != nil {
			*value = *own
		} else if group != nil {
			*value = *group
		}
	}
	pick(&out.Disk, func(o Override) *int { return o.Disk })
	pick(&out.Memory, func(o Override) *int { return o.Memory })
	pick(&out.Inode, func(o Override) *int { return o.Inode })
	return out
}
