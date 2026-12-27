package ops

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

// untrusting lists the enrolled servers not known to trust the other hub.
func (s *Service) untrusting(ctx context.Context) ([]store.Server, error) {
	servers, err := s.store.Servers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list servers: %w", err)
	}
	want := gateway.HubTrustID(s.cfg.Peer)
	var out []store.Server
	for _, v := range servers {
		if v.Status == store.ServerPending {
			continue
		}
		var have string
		if err := s.state(ctx, v.ID, gateway.StateTrustedHub, &have); err != nil {
			return nil, err
		}
		if have != want {
			out = append(out, v)
		}
	}
	return out, nil
}

// trustStandby tells the servers about the other hub. Only an approved command
// can: a hub on its own must not be able to add a CA.
func (b *builder) trustStandby(params json.RawMessage) error {
	if err := decode(params, &struct{}{}); err != nil {
		return err
	}
	peer := b.s.cfg.Peer
	if peer == nil {
		return unavailable("This hub has no standby hub configured")
	}
	identity, err := hubIdentity(peer)
	if err != nil {
		return err
	}
	targets, err := b.s.untrusting(b.ctx)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return conflict("Every server already trusts the standby hub")
	}
	if len(targets) > signer.MaxPayloads {
		targets = targets[:signer.MaxPayloads]
		b.warn("warning", "", "Only some servers can be signed at a time: approve again for the rest")
	}
	for _, v := range targets {
		n, err := b.command(v.ID, isolationTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdateTrust{UpdateTrust: &wardenv1.UpdateTrust{
				AddHubs: []*wardenv1.TrustedHub{proto.CloneOf(peer)}}}
		})
		if err != nil {
			return err
		}
		b.add(0, v.ID, n)
		b.note(v.ID, identity, nil)
	}
	b.plan.Effect.TrustHub = gateway.HubTrustID(peer)
	b.plan.Summary = fmt.Sprintf("Let %s trust standby hub %s", servers(len(targets)), peer.GetUrl())
	b.warn("danger", "", "These servers will accept connections to that hub: check the address and the CA fingerprint")
	return nil
}

// hubIdentity lists everything the command would make a server accept, and
// refuses a peer that was not fully described.
func hubIdentity(peer *wardenv1.TrustedHub) ([]string, error) {
	ca := sha256.Sum256(peer.GetCaDer())
	out := []string{"Trust hub " + peer.GetUrl() + " (address " + strings.Join(peer.GetAddresses(), ", ") +
		"), CA SHA-256 " + hex.EncodeToString(ca[:])}
	classes := map[wardenv1.CommandClass]bool{}
	for _, k := range peer.GetTrust().GetKeys() {
		class := "automatic command"
		if k.GetMaxClass() == wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
			class = "approved command"
		}
		if k.GetKeyId() != "" && len(k.GetEd25519PublicKey()) == ed25519.PublicKeySize {
			classes[k.GetMaxClass()] = true
			out = append(out, "Key "+k.GetKeyId()+": "+class)
		}
	}
	cas := 0
	for _, line := range peer.GetTrust().GetSshCaAuthorizedKeys() {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil {
			cas++
			out = append(out, "SSH CA "+ssh.FingerprintSHA256(key))
		}
	}
	if len(peer.GetCaDer()) == 0 || !classes[wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC] ||
		!classes[wardenv1.CommandClass_COMMAND_CLASS_APPROVED] || cas == 0 {
		return nil, conflict("The peer.json file is missing the CA, the command key or the SSH CA of the other hub: run warden-hub init again on that hub and copy the new file")
	}
	return out, nil
}
