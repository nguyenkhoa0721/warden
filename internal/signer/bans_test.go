package signer_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/command"
	"warden/internal/signer"
)

func (e *env) bans(sync *wardenv1.SyncBans) []byte {
	return e.cmd(func(c *wardenv1.Command) { c.Body = &wardenv1.Command_SyncBans{SyncBans: sync} })
}

func (e *env) ban(cidr string, lasts time.Duration) *wardenv1.Ban {
	return &wardenv1.Ban{Cidr: cidr, ExpiresAt: timestamppb.New(e.now.Add(lasts))}
}

func TestApproveBans(t *testing.T) {
	e := newEnv(t)
	operator := e.add("op", signer.RoleOperator)
	sync := &wardenv1.SyncBans{
		Add: []*wardenv1.Ban{
			e.ban("203.0.0.0/16", firewall.MaxBanDuration), e.ban("10.0.0.0/8", time.Hour),
			e.ban("2001:db8::/32", time.Hour), e.ban("198.51.100.7", time.Hour),
		},
		RemoveCidrs: []string{"192.0.2.0/24"},
	}
	for i := range 90 {
		sync.Add = append(sync.Add, e.ban(fmt.Sprintf("198.18.%d.0/24", i), time.Hour))
	}
	signed, err := approve(e, operator, e.bans(sync))
	if err != nil {
		t.Fatal(err)
	}
	// An agent takes it from the approving key, which is how it knows that a
	// person agreed.
	k := e.s.PublicKeys()
	v, err := command.NewVerifier("srv_1", &wardenv1.TrustBundle{Keys: []*wardenv1.TrustedKey{{
		KeyId: k.ApprovalKeyID, Ed25519PublicKey: k.ApprovalKey, MaxClass: wardenv1.CommandClass_COMMAND_CLASS_APPROVED,
	}}}, &memory{state: command.State{Term: 1}}, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(signed[0]); err != nil || signed[0].KeyId != k.ApprovalKeyID {
		t.Fatal(err)
	}
	log, err := os.ReadFile(filepath.Join(e.dir, "signed.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Ban 203.0.0.0/16 (65,536 addresses) until 2027-01-03T12:00:00Z",
		"Ban 10.0.0.0/8 (16,777,216 addresses) until",
		"Ban 2001:db8::/32 (2^96 addresses) until",
		"Ban 198.51.100.7/32 (1 address) until",
		"Ban 198.18.89.0/24 (256 addresses) until",
		"Lift ban on 192.0.2.0/24 (256 addresses)",
	} {
		if !strings.Contains(string(log), want) {
			t.Errorf("log lacks %q", want)
		}
	}
}

func TestApproveBanRefusals(t *testing.T) {
	e := newEnv(t)
	viewer := e.add("view", signer.RoleViewer)
	one := func(cidr string) *wardenv1.SyncBans {
		return &wardenv1.SyncBans{Add: []*wardenv1.Ban{e.ban(cidr, time.Hour)}}
	}
	many := &wardenv1.SyncBans{RemoveCidrs: []string{"192.0.2.1"}}
	for i := range 100 {
		many.Add = append(many.Add, e.ban(fmt.Sprintf("198.18.%d.0/24", i), time.Hour))
	}
	tests := map[string]struct {
		sync *wardenv1.SyncBans
		want error
	}{
		"101 entries":  {many, signer.ErrInvalid},
		"nothing":      {&wardenv1.SyncBans{}, signer.ErrInvalid},
		"replace all":  {&wardenv1.SyncBans{ReplaceAll: true, Add: one("192.0.2.1").Add}, signer.ErrInvalid},
		"wide v4":      {one("2.0.0.0/7"), signer.ErrInvalid},
		"wide v6":      {one("2001:db8::/31"), signer.ErrInvalid},
		"everything":   {one("0.0.0.0/0"), signer.ErrInvalid},
		"not a range":  {one("example.com"), signer.ErrInvalid},
		"zone":         {one("fe80::1%eth0"), signer.ErrInvalid},
		"mapped":       {one("::ffff:192.0.2.1"), signer.ErrInvalid},
		"host bits":    {one("203.0.113.7/16"), signer.ErrInvalid},
		"wide removal": {&wardenv1.SyncBans{RemoveCidrs: []string{"0.0.0.0/0"}}, signer.ErrInvalid},
		"bad removal":  {&wardenv1.SyncBans{RemoveCidrs: []string{"x"}}, signer.ErrInvalid},
		"no end":       {&wardenv1.SyncBans{Add: []*wardenv1.Ban{{Cidr: "192.0.2.1"}}}, signer.ErrInvalid},
		"ended":        {&wardenv1.SyncBans{Add: []*wardenv1.Ban{e.ban("192.0.2.1", 0)}}, signer.ErrExpired},
		"too long":     {&wardenv1.SyncBans{Add: []*wardenv1.Ban{e.ban("192.0.2.1", firewall.MaxBanDuration+time.Second)}}, signer.ErrExpired},
	}
	for name, tt := range tests {
		if _, err := approve(e, e.owner, e.bans(tt.sync)); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
	if _, err := approve(e, viewer, e.bans(one("192.0.2.1"))); !errors.Is(err, signer.ErrForbidden) {
		t.Errorf("viewer: %v", err)
	}
}
