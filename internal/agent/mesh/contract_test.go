package mesh

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"warden/internal/policy"
)

// What the hub compiles has to be what the agent accepts.
func TestAcceptsWhatTheHubCompiles(t *testing.T) {
	first := policy.MeshNetwork.Addr().Next()
	f := policy.Fleet{WireGuardPort: 51820, Servers: []policy.Server{
		{ID: "app", Name: "app", SSHPort: 22, MeshIP: first, PublicIPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		{ID: "db", Name: "db", SSHPort: 22, MeshIP: first.Next(), PublicIPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
	}}
	specs, err := policy.CompileMesh(f, []policy.Rule{{ID: "r", Name: "app to db", Path: policy.PathWireGuard,
		Sources: []policy.Endpoint{{Type: policy.EndpointServer, Value: "app"}},
		Targets: []policy.Endpoint{{Type: policy.EndpointServer, Value: "db"}}, Protocol: "tcp", Ports: "5432"}})
	if err != nil {
		t.Fatal(err)
	}
	for id, spec := range specs {
		if len(spec.Peers) != 1 {
			t.Fatalf("%s: %d peers", id, len(spec.Peers))
		}
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		spec.Peers[0].PublicKey = key.PublicKey().String()
		if _, err := parseConfig(spec, Key{1}); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}
