package policy_test

import (
	"slices"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/policy"
)

func TestRelayPortOpensOnlyOnRelays(t *testing.T) {
	servers := []policy.Server{
		{ID: "relay", Name: "relay", SSHPort: 22, RelayPort: 51822, Mode: wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE},
		{ID: "app", Name: "app", SSHPort: 22, Mode: wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE},
	}
	after, err := policy.Compile(policy.Fleet{Servers: servers}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if after["relay"].GetRelayPort() != 51822 || after["app"].GetRelayPort() != 0 {
		t.Fatalf("relay ports %d and %d", after["relay"].GetRelayPort(), after["app"].GetRelayPort())
	}
	servers[0].RelayPort = 0
	before, err := policy.Compile(policy.Fleet{Servers: servers}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	diffs := policy.Diff(policy.Fleet{Servers: servers}, before, after)
	if len(diffs) != 1 || !slices.Contains(diffs[0].Added, "Open UDP port 51822 (relay) on relay") {
		t.Fatalf("diff %+v", diffs)
	}
}
