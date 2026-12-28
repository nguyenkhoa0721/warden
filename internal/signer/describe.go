package signer

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
)

// hasUnknown reports fields that this build of the protocol does not know.
func hasUnknown(m protoreflect.Message) bool {
	if len(m.GetUnknown()) > 0 {
		return true
	}
	found := false
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case f.Message() == nil:
		case f.IsList():
			for i := range v.List().Len() {
				found = found || hasUnknown(v.List().Get(i).Message())
			}
		case f.IsMap():
			// No command has a map of messages; treat one as not understood.
			found = true
		default:
			found = hasUnknown(v.Message())
		}
		return !found
	})
	return found
}

const maxDetail = 512

// describe says, in the signer's own words, what it is about to sign. The hub's
// description is never used. Secrets such as trap keys are left out.
func describe(cmd *wardenv1.Command, payload []byte) string {
	var d string
	switch b := cmd.GetBody().(type) {
	case *wardenv1.Command_ApplyFirewall:
		spec := b.ApplyFirewall.GetSpec()
		rules := make([]string, 0, len(spec.GetRules()))
		for _, r := range spec.GetRules() {
			var ports []string
			for _, p := range r.GetPorts() {
				ports = append(ports, fmt.Sprintf("%d-%d", p.GetFirst(), p.GetLast()))
			}
			rules = append(rules, fmt.Sprintf("%s %s from %s", r.GetProtocol(), strings.Join(ports, ","), strings.Join(r.GetSourceCidrs(), ",")))
		}
		d = fmt.Sprintf("revision %d, %s, %d rules: %q", spec.GetRevision(), spec.GetMode(), len(rules), rules)
	case *wardenv1.Command_SyncAllowlist:
		d = fmt.Sprintf("%q", b.SyncAllowlist.GetCidrs())
	case *wardenv1.Command_SyncMesh:
		var peers []string
		for _, p := range b.SyncMesh.GetPeers() {
			peers = append(peers, p.GetServerId())
		}
		d = fmt.Sprintf("address %q, peers %q", b.SyncMesh.GetAddress(), peers)
	case *wardenv1.Command_SetRelayRole:
		d = fmt.Sprintf("enabled %t, %d pairs", b.SetRelayRole.GetEnabled(), len(b.SetRelayRole.GetPairs()))
	case *wardenv1.Command_UnfreezeWorkload:
		d = workload(b.UnfreezeWorkload.GetWorkload())
	case *wardenv1.Command_KillProcess:
		d = fmt.Sprintf("pid %d", b.KillProcess.GetProcess().GetPid())
	case *wardenv1.Command_RestartUnit:
		d = fmt.Sprintf("unit %q", b.RestartUnit.GetUnit())
	case *wardenv1.Command_UpdateAgent:
		u := b.UpdateAgent
		d = fmt.Sprintf("version %q from %q, sha256 %x", u.GetVersion(), u.GetUrl(), u.GetSha256())
	case *wardenv1.Command_UpdatePackages:
		// The count comes first: a long list is cut, and must not look short.
		if list := b.UpdatePackages.GetPackages(); len(list) > 0 {
			d = fmt.Sprintf("%d packages: %q", len(list), list)
		} else {
			d = "all pending security updates"
		}
	case *wardenv1.Command_RemoveSshKey:
		d = fmt.Sprintf("user %q, key %q", b.RemoveSshKey.GetUser(), b.RemoveSshKey.GetFingerprint())
	case *wardenv1.Command_RemoveJob:
		// The file name ends the path, so a long one loses its middle.
		d = fmt.Sprintf("path %q, sha256 %q", elide(b.RemoveJob.GetPath(), 300), b.RemoveJob.GetSha256())
	case *wardenv1.Command_OpenSshTunnel:
		d = fmt.Sprintf("tunnel %q as %q", b.OpenSshTunnel.GetTunnelId(), b.OpenSshTunnel.GetUser())
	case *wardenv1.Command_IsolateServer:
		d = fmt.Sprintf("keeping hub %q and admins %q", b.IsolateServer.GetKeepHubCidrs(), b.IsolateServer.GetKeepAdminCidrs())
	case *wardenv1.Command_SetTraps:
		d = fmt.Sprintf("%d traps", len(b.SetTraps.GetTraps()))
	case *wardenv1.Command_AssumeLeadership:
		d = fmt.Sprintf("term %d, hub %q", b.AssumeLeadership.GetTerm(), b.AssumeLeadership.GetHubId())
	case *wardenv1.Command_UpdateTrust:
		d = describeTrust(b.UpdateTrust)
	case *wardenv1.Command_SetAppSec:
		d = b.SetAppSec.GetMode().String()
	case *wardenv1.Command_BlockIsolatedPeer:
		d = fmt.Sprintf("peer %q, %q", b.BlockIsolatedPeer.GetServerId(), b.BlockIsolatedPeer.GetCidrs())
	case *wardenv1.Command_ReleaseIsolatedPeer:
		d = fmt.Sprintf("peer %q", b.ReleaseIsolatedPeer.GetServerId())
	}
	if len(d) > maxDetail {
		d = d[:maxDetail] + "..."
	}
	if bans := cmd.GetSyncBans(); bans != nil {
		d = describeBans(bans)
	}
	// The hash ties the line to the exact bytes even when the text was cut.
	return fmt.Sprintf("%s on server %q (%s), payload sha256 %x", command.Kind(cmd), cmd.GetServerId(), d, sha256.Sum256(payload))
}

func elide(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return s[:most/2] + "..." + s[len(s)-most/2:]
}

func workload(w *wardenv1.WorkloadRef) string {
	switch t := w.GetTarget().(type) {
	case *wardenv1.WorkloadRef_ContainerId:
		return fmt.Sprintf("container %q", t.ContainerId)
	case *wardenv1.WorkloadRef_SystemdUnit:
		return fmt.Sprintf("unit %q", t.SystemdUnit)
	case *wardenv1.WorkloadRef_Process:
		return fmt.Sprintf("pid %d", t.Process.GetPid())
	}
	return "nothing"
}

func describeTrust(t *wardenv1.UpdateTrust) string {
	d := fmt.Sprintf("revoke %q", t.GetRevokedKeyIds())
	for _, h := range t.GetAddHubs() {
		d += fmt.Sprintf(", trust hub %q %q with CA %x", h.GetUrl(), h.GetAddresses(), sha256.Sum256(h.GetCaDer()))
		for _, k := range h.GetTrust().GetKeys() {
			d += fmt.Sprintf(", key %q up to %v", k.GetKeyId(), k.GetMaxClass())
		}
		for _, line := range h.GetTrust().GetSshCaAuthorizedKeys() {
			name := "unreadable"
			if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
				name = ssh.FingerprintSHA256(k)
			}
			d += ", SSH CA " + name
		}
	}
	return d
}
