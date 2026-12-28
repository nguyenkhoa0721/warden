package ops

import (
	"context"
	"slices"

	"warden/internal/policy"
)

// UpdateNeedsPasskey reports whether an edit of a server can change who a
// firewall lets in: its addresses, whether it is a management server, or a
// group that a rule names. Such an edit is confirmed like a settings change,
// because the next firewall approval is where it takes effect and a person
// may not notice it there.
func (s *Service) UpdateNeedsPasskey(ctx context.Context, id string, p ServerPatch) (bool, error) {
	if len(p.ConfirmIPs) > 0 {
		return true, nil
	}
	if p.IsController == nil && p.GroupIDs == nil {
		return false, nil
	}
	v, err := s.store.Server(ctx, id)
	if err != nil {
		return false, lookup(err)
	}
	if p.IsController != nil && *p.IsController != v.IsController {
		return true, nil
	}
	if p.GroupIDs == nil {
		return false, nil
	}
	used, err := s.ruleGroups(ctx)
	if err != nil {
		return false, err
	}
	for group := range used {
		if slices.Contains(v.GroupIDs, group) != slices.Contains(*p.GroupIDs, group) {
			return true, nil
		}
	}
	return false, nil
}

// GroupNeedsPasskey reports whether setting the members of a group changes who
// a rule of the firewall means.
func (s *Service) GroupNeedsPasskey(ctx context.Context, id string, serverIDs []string) (bool, error) {
	used, err := s.ruleGroups(ctx)
	if err != nil || !used[id] {
		return false, err
	}
	groups, err := s.store.Groups(ctx)
	if err != nil {
		return false, err
	}
	for _, g := range groups {
		if g.ID == id {
			want := slices.Compact(slices.Sorted(slices.Values(serverIDs)))
			have := slices.DeleteFunc(slices.Sorted(slices.Values(g.ServerIDs)), func(v string) bool { return v == "" })
			return !slices.Equal(want, have), nil
		}
	}
	return false, ErrNotFound
}

// ruleGroups are the groups named by the current rules.
func (s *Service) ruleGroups(ctx context.Context) (map[string]bool, error) {
	cur, err := s.store.CurrentPolicy(ctx)
	if err != nil {
		return nil, err
	}
	open, err := s.store.PathMigrations(ctx)
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, r := range expectedRules(cur.Rules, open) {
		for _, e := range []policy.Endpoint{r.Source, r.Target} {
			if e.Type == policy.EndpointGroup {
				used[e.Value] = true
			}
		}
	}
	return used, nil
}
