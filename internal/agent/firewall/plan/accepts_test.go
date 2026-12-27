package plan

import (
	"net/netip"
	"slices"
	"testing"

	wardenv1 "warden/gen/warden/v1"
)

func TestAcceptsNew(t *testing.T) {
	spec, err := Validate(&wardenv1.FirewallSpec{
		Revision: 1, Mode: wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"192.0.2.1/32"},
			AdminCidrs: []string{"192.0.2.2/32", "2001:db8::/64"}, SshPort: 2222},
	})
	if err != nil {
		t.Fatal(err)
	}
	table := Main(spec, Env{Trusted: []string{"lo"}})
	admin4, admin6 := netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8::/64")
	for name, tc := range map[string]struct {
		source netip.Prefix
		port   uint16
		want   bool
	}{
		"admin":          {admin4, 2222, true},
		"admin over v6":  {admin6, 2222, true},
		"another port":   {admin4, 22, false},
		"a stranger":     {netip.MustParsePrefix("198.51.100.7/32"), 2222, false},
		"a wider range":  {netip.MustParsePrefix("192.0.2.0/24"), 2222, false},
		"the other hubs": {netip.MustParsePrefix("192.0.2.1/32"), 2222, true},
	} {
		if got := AcceptsNew(table, tc.source, tc.port); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}

	// The compiler's mistakes it is there to catch.
	tamper := func(edit func(rules []Rule) []Rule) Table {
		out := table
		out.Chains = slices.Clone(table.Chains)
		out.Chains[0].Rules = edit(slices.Clone(table.Chains[0].Rules))
		return out
	}
	accept := slices.IndexFunc(table.Chains[0].Rules, func(r Rule) bool { return len(r.DPorts) == 1 && r.DPorts[0].First == 2222 })
	for name, broken := range map[string]Table{
		"no SSH rules": tamper(func(r []Rule) []Rule {
			return slices.DeleteFunc(r, func(r Rule) bool { return len(r.DPorts) == 1 && r.DPorts[0].First == 2222 })
		}),
		"a drop before them": tamper(func(r []Rule) []Rule { return slices.Insert(r, accept, Rule{Verdict: VerdictDrop}) }),
		"a set drop before them": tamper(func(r []Rule) []Rule {
			return slices.Insert(r, accept, Rule{Family: FamilyV4, SourceSet: "ban4", Verdict: VerdictDrop})
		}),
	} {
		if AcceptsNew(broken, admin4, 2222) {
			t.Errorf("accepted with %s", name)
		}
	}
}
