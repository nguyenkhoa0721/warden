package policy

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Bounds on a rule's port list, so one row cannot blow up a kernel set.
const (
	maxPortsLength = 512
	maxPortRanges  = 64
)

// PortRange is an inclusive range of ports.
type PortRange struct {
	First uint16
	Last  uint16
}

func (r PortRange) String() string {
	if r.First == r.Last {
		return strconv.Itoa(int(r.First))
	}
	return fmt.Sprintf("%d-%d", r.First, r.Last)
}

// ParsePorts reads a list such as "80,443,8000-8010" and returns it sorted,
// with overlapping and adjacent ranges merged.
func ParsePorts(s string) ([]PortRange, error) {
	if len(s) > maxPortsLength {
		return nil, errors.New("port list is too long")
	}
	parts := strings.Split(s, ",")
	if len(parts) > maxPortRanges {
		return nil, fmt.Errorf("more than %d port ranges", maxPortRanges)
	}
	ranges := make([]PortRange, 0, len(parts))
	for _, part := range parts {
		first, last, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := parsePort(first)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = parsePort(last); err != nil {
				return nil, err
			}
		}
		if b < a {
			return nil, fmt.Errorf("port range %d-%d is reversed", a, b)
		}
		ranges = append(ranges, PortRange{a, b})
	}
	return mergeRanges(ranges), nil
}

func parsePort(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("port %.16q is not a number from 1 to 65535", s)
	}
	return uint16(n), nil
}

func mergeRanges(in []PortRange) []PortRange {
	slices.SortFunc(in, func(a, b PortRange) int {
		return cmp.Or(cmp.Compare(a.First, b.First), cmp.Compare(a.Last, b.Last))
	})
	out := in[:0]
	for _, r := range in {
		if n := len(out); n > 0 && uint32(r.First) <= uint32(out[n-1].Last)+1 {
			out[n-1].Last = max(out[n-1].Last, r.Last)
			continue
		}
		out = append(out, r)
	}
	return out
}

// subtractRanges returns the ports in a that are not in b. Both are merged.
func subtractRanges(a, b []PortRange) []PortRange {
	var out []PortRange
	for _, r := range a {
		next, last := uint32(r.First), uint32(r.Last)
		for _, s := range b {
			if uint32(s.Last) < next || uint32(s.First) > last {
				continue
			}
			if uint32(s.First) > next {
				out = append(out, PortRange{uint16(next), s.First - 1})
			}
			next = uint32(s.Last) + 1
		}
		if next <= last {
			out = append(out, PortRange{uint16(next), uint16(last)})
		}
	}
	return out
}

func containsPort(ranges []PortRange, port uint16) bool {
	return slices.ContainsFunc(ranges, func(r PortRange) bool { return r.First <= port && port <= r.Last })
}

func joinRanges(ranges []PortRange) string {
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}
