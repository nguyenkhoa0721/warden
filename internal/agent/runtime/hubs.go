package runtime

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
)

const (
	// updateFile holds what approved commands changed since enrollment. One
	// file, so that a change is stored whole or not at all.
	updateFile = "trust-update.json"
	maxSSHCAs  = 8
	maxHubURL  = 256
	maxCA      = 16 << 10
)

// addedHub is a hub an approved UpdateTrust added. Its CA vouches for that hub
// and for no other.
type addedHub struct {
	URL       string   `json:"url"`
	Addresses []string `json:"addresses"`
	CA        []byte   `json:"ca_der"`
}

type trustUpdate struct {
	Bundle []byte     `json:"trust_bundle"`
	Hubs   []addedHub `json:"hubs"`
}

// readUpdate returns nil when nothing was changed since enrollment.
func readUpdate(dir string) (*wardenv1.TrustBundle, []addedHub, error) {
	var u trustUpdate
	if err := loadJSON(filepath.Join(dir, updateFile), &u); err != nil {
		return nil, nil, err
	}
	if len(u.Bundle) == 0 {
		return nil, nil, nil
	}
	bundle := &wardenv1.TrustBundle{}
	if err := proto.Unmarshal(u.Bundle, bundle); err != nil {
		return nil, nil, fmt.Errorf("parse the updated trust bundle: %w", err)
	}
	if len(u.Hubs) > maxHubs {
		return nil, nil, errors.New("too many added hubs")
	}
	return bundle, u.Hubs, nil
}

func writeUpdate(dir string, bundle *wardenv1.TrustBundle, hubs []addedHub) error {
	raw, err := proto.Marshal(bundle)
	if err != nil {
		return err
	}
	return saveJSON(filepath.Join(dir, updateFile), trustUpdate{Bundle: raw, Hubs: hubs})
}

// hubKey is equal for URLs that name the same listener.
func hubKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// parseTrustedHub accepts an https URL without anything but a host and port,
// plain IP addresses and one self-signed CA certificate.
func parseTrustedHub(h *wardenv1.TrustedHub, now time.Time) (addedHub, error) {
	var none addedHub
	raw := h.GetUrl()
	u, err := url.Parse(raw)
	if err != nil || len(raw) > maxHubURL || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return none, errors.New("a hub URL must be https://host:port")
	}
	if len(h.GetAddresses()) == 0 || len(h.GetAddresses()) > maxAddresses {
		return none, fmt.Errorf("a hub needs between 1 and %d addresses", maxAddresses)
	}
	out := addedHub{URL: strings.TrimSuffix(raw, "/"), CA: bytes.Clone(h.GetCaDer())}
	for _, s := range h.GetAddresses() {
		ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return none, errors.New("a hub address is not a usable IP address")
		}
		out.Addresses = append(out.Addresses, ip.Unmap().String())
	}
	if len(out.CA) > maxCA {
		return none, errors.New("the hub CA is too large")
	}
	ca, err := x509.ParseCertificate(out.CA)
	if err != nil || !ca.BasicConstraintsValid || !ca.IsCA || !bytes.Equal(ca.RawIssuer, ca.RawSubject) || ca.CheckSignatureFrom(ca) != nil {
		return none, errors.New("the hub CA is not one self-signed CA certificate")
	}
	if now.After(ca.NotAfter) {
		return none, errors.New("the hub CA has expired")
	}
	return out, nil
}

// endpointsLocked lists every hub: those of the enrollment, some perhaps replaced,
// then those added since. Callers hold mu or own id exclusively.
func (id *identity) endpointsLocked(added []addedHub) []*wardenv1.HubEndpoint {
	out := make([]*wardenv1.HubEndpoint, 0, len(id.hubs)+len(added))
	for _, h := range id.hubs {
		out = append(out, proto.Clone(h).(*wardenv1.HubEndpoint))
	}
	for _, x := range added {
		i := slices.IndexFunc(out, func(h *wardenv1.HubEndpoint) bool { return hubKey(h.GetUrl()) == hubKey(x.URL) })
		if i < 0 {
			// Only AssumeLeadership makes an added hub the leader.
			out = append(out, &wardenv1.HubEndpoint{Url: x.URL, Addresses: slices.Clone(x.Addresses), Standby: true})
			continue
		}
		out[i].Addresses = slices.Clone(x.Addresses)
	}
	return out
}

func (id *identity) endpoints() []*wardenv1.HubEndpoint {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.endpointsLocked(id.added)
}

// hub returns the endpoint of a hub and the CAs its certificate must come from.
func (id *identity) hub(raw string) (*wardenv1.HubEndpoint, []*x509.Certificate, error) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	key := hubKey(raw)
	var endpoint *wardenv1.HubEndpoint
	for _, h := range id.endpointsLocked(id.added) {
		if hubKey(h.GetUrl()) == key {
			endpoint = h
		}
	}
	if endpoint == nil {
		return nil, nil, errors.New("unknown hub")
	}
	for _, x := range id.added {
		if hubKey(x.URL) == key {
			ca, err := x509.ParseCertificate(x.CA)
			if err != nil {
				return nil, nil, fmt.Errorf("parse the hub CA: %w", err)
			}
			return endpoint, []*x509.Certificate{ca}, nil
		}
	}
	return endpoint, id.cas, nil
}

// mergeHubs validates new hubs and returns the list of added ones with them.
func (id *identity) mergeHubs(add []*wardenv1.TrustedHub, now time.Time) (merged []addedHub, changed []string, err error) {
	if len(add) > maxHubs {
		return nil, nil, fmt.Errorf("at most %d hubs", maxHubs)
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	merged = slices.Clone(id.added)
	for _, h := range add {
		x, err := parseTrustedHub(h, now)
		if err != nil {
			return nil, nil, err
		}
		key := hubKey(x.URL)
		// A hub already known keeps the spelling its link goes by.
		for _, known := range id.endpointsLocked(merged) {
			if hubKey(known.GetUrl()) == key {
				x.URL = known.GetUrl()
			}
		}
		if i := slices.IndexFunc(merged, func(y addedHub) bool { return hubKey(y.URL) == key }); i >= 0 {
			merged[i] = x
		} else {
			merged = append(merged, x)
		}
		changed = append(changed, x.URL)
	}
	if len(id.endpointsLocked(merged)) > maxHubs {
		return nil, nil, fmt.Errorf("at most %d hubs", maxHubs)
	}
	return merged, changed, nil
}

// trustChange is an UpdateTrust that has been worked out and not yet made.
type trustChange struct {
	bundle *wardenv1.TrustBundle
	hubs   []addedHub
	keys   []*wardenv1.TrustedKey // to add; the verifier judges them
	urls   []string               // hubs to connect to
}

// sshCAKey identifies the public key of an authorized_keys line.
func sshCAKey(line string) (string, error) {
	if len(line) > 4096 || strings.ContainsAny(line, "\r\n") {
		return "", errors.New("malformed SSH CA key")
	}
	key, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(options) > 0 {
		return "", errors.New("malformed SSH CA key")
	}
	return string(key.Marshal()), nil
}

// planUpdate works out the trust an UpdateTrust would leave behind and checks
// everything about it but the command keys, which the verifier does.
func (id *identity) planUpdate(cmd *wardenv1.UpdateTrust, now time.Time) (trustChange, error) {
	var c trustChange
	var err error
	if c.hubs, c.urls, err = id.mergeHubs(cmd.GetAddHubs(), now); err != nil {
		return c, err
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	c.bundle = proto.Clone(id.trust).(*wardenv1.TrustBundle)
	c.bundle.Keys = slices.DeleteFunc(c.bundle.Keys, func(k *wardenv1.TrustedKey) bool {
		return slices.Contains(cmd.GetRevokedKeyIds(), k.GetKeyId())
	})
	cas := map[string]bool{}
	for _, line := range c.bundle.SshCaAuthorizedKeys {
		if key, err := sshCAKey(line); err == nil {
			cas[key] = true
		}
	}
	for _, h := range cmd.GetAddHubs() {
		for _, k := range h.GetTrust().GetKeys() {
			if len(c.keys) == maxHubs*maxSSHCAs {
				return c, errors.New("too many keys")
			}
			c.keys = append(c.keys, k)
			if !slices.ContainsFunc(c.bundle.Keys, func(x *wardenv1.TrustedKey) bool { return x.GetKeyId() == k.GetKeyId() }) {
				c.bundle.Keys = append(c.bundle.Keys, k)
			}
		}
		for _, line := range h.GetTrust().GetSshCaAuthorizedKeys() {
			key, err := sshCAKey(line)
			if err != nil {
				return c, err
			}
			if cas[key] {
				continue
			}
			cas[key] = true
			c.bundle.SshCaAuthorizedKeys = append(c.bundle.SshCaAuthorizedKeys, line)
		}
	}
	if len(c.bundle.SshCaAuthorizedKeys) > maxSSHCAs {
		return c, fmt.Errorf("more than %d SSH CAs", maxSSHCAs)
	}
	return c, nil
}

// commit stores a change and then writes the SSH CA file, undoing the first
// when the second fails.
func (id *identity) commit(c trustChange, sshDir string, own *OwnWrites) error {
	id.mu.Lock()
	trust, added := id.trust, id.added
	err := writeUpdate(id.dir, c.bundle, c.hubs)
	if err == nil {
		id.trust, id.added = c.bundle, c.hubs
	}
	id.mu.Unlock()
	if err != nil {
		return fmt.Errorf("store trust: %w", err)
	}
	if err := id.installSSHCA(sshDir, own); err != nil {
		id.mu.Lock()
		defer id.mu.Unlock()
		id.trust, id.added = trust, added
		return errors.Join(fmt.Errorf("install SSH CA: %w", err), writeUpdate(id.dir, trust, added))
	}
	return nil
}
