package app

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"warden/internal/hub/adapter/probe"
	"warden/internal/hub/alert"
	"warden/internal/hub/api"
	"warden/internal/hub/ha"
	"warden/internal/hub/ops"
)

// Config is everything the hub is built from. cmd/warden-hub fills it from the
// configuration file, the environment and the credential files.
type Config struct {
	// PublicURL is the address of the UI, "https://host[:port]". It is the
	// WebAuthn origin and where servers fetch the installer.
	PublicURL string
	// RPID is the passkeys' domain: the host or a parent of it.
	RPID     string
	StateDir string // databases, keys and recordings; absolute
	HubID    string // empty makes one and keeps it
	Standby  bool

	// MasterKey encrypts secret columns; 32 bytes. Both hubs of a pair need the
	// same one, since the standby reads the primary's database. PeerMasterKey
	// opens what the other hub sealed, when the keys differ.
	MasterKey     []byte
	PeerMasterKey []byte

	SignerSocket string

	// AgentURL is what agents dial, "https://host:8443" when empty. EnrollAddr
	// is where they enroll, the public host and port 8444 when empty.
	AgentURL       string
	EnrollAddr     string
	HubAddresses   []netip.Addr
	AdminCIDRs     []netip.Prefix
	TrustedProxies []netip.Prefix
	// AgentsBehindProxy says a TCP proxy sits in front of the agents' port, so
	// their connections say nothing about the servers' addresses.
	AgentsBehindProxy bool

	ReleaseDir string // empty serves no installer and offers no agent updates

	Peer *Peer // the other hub, or nil

	// Replica is the replicated core.db: what a standby restores from and what
	// a primary watches. Nil when there is no replication.
	Replica ha.Source
	// ReplicaPath is where the replica is, as ReplicaLocation names it; empty
	// when that is not known.
	ReplicaPath string
	// Disk replaces how the free space of the state directory is read.
	Disk func(dir string) (ops.DiskSpace, error)

	CoolifySecret string // empty leaves the webhook off
	CoolifyAddrs  []netip.Prefix
	HeartbeatURL  string

	RecordTerminals bool
	// Outbound allows the hub to fetch Cloudflare's address ranges.
	Outbound bool

	UI http.Handler

	// Probes and AlertHTTP replace how the hub reaches the services it checks
	// and the channels it alerts. Zero values keep the dial guard that refuses
	// loopback and metadata addresses.
	Probes    probe.Options
	AlertHTTP alert.HTTPOptions

	// StandbyCycle is how often a standby restores (a minute), StandbyRefresh
	// how often it starts showing the newest copy while the primary is up (five
	// minutes).
	StandbyCycle   time.Duration
	StandbyRefresh time.Duration

	Limits api.LimitOptions
	Stream api.BrokerOptions
	Log    *slog.Logger
	Now    func() time.Time
}

var hubIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// validate checks the configuration and fills in the defaults.
func (c *Config) validate() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || c.PublicURL != "https://"+u.Host ||
		c.PublicURL != strings.ToLower(c.PublicURL) || strings.ContainsAny(u.Host, `"'$\ `+"`") {
		return errors.New("the public URL must be https://host[:port] in lower case, without a path")
	}
	host := u.Hostname()
	if c.RPID == "" || host != c.RPID && !strings.HasSuffix(host, "."+c.RPID) {
		return errors.New("the RP ID must be the public host or a parent domain of it")
	}
	if !filepath.IsAbs(c.StateDir) {
		return errors.New("the state directory must be an absolute path")
	}
	if len(c.MasterKey) != 32 {
		return errors.New("the master key must be 32 bytes")
	}
	if c.PeerMasterKey != nil && len(c.PeerMasterKey) != 32 {
		return errors.New("the peer master key must be 32 bytes")
	}
	if c.HubID != "" && !hubIDPattern.MatchString(c.HubID) {
		return errors.New("the hub ID is 1 to 32 lower case letters, digits and hyphens")
	}
	if c.AgentURL == "" {
		c.AgentURL = "https://" + net.JoinHostPort(host, "8443")
	}
	agent, err := url.Parse(c.AgentURL)
	if err != nil || agent.Scheme != "https" || agent.Host == "" || c.AgentURL != "https://"+agent.Host {
		return errors.New("the agent URL must be https://host:port without a path")
	}
	if c.EnrollAddr != "" && !regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]{1,200}$`).MatchString(c.EnrollAddr) {
		return errors.New("the enrollment address must be host:port")
	}
	if c.ReleaseDir != "" && !filepath.IsAbs(c.ReleaseDir) {
		return errors.New("the release directory must be an absolute path")
	}
	if c.Standby && c.Replica == nil {
		return errors.New("a standby needs a replica to restore from")
	}
	if c.SignerSocket == "" {
		return errors.New("the signer socket is required")
	}
	if c.CoolifySecret != "" && len(c.CoolifySecret) < 24 {
		return fmt.Errorf("the Coolify webhook secret must be at least 24 characters")
	}
	if c.StandbyCycle <= 0 {
		c.StandbyCycle = time.Minute
	}
	if c.StandbyRefresh <= 0 {
		c.StandbyRefresh = 5 * time.Minute
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if err := c.checkReplicaPath(); err != nil {
		return err
	}
	return nil
}

// portOf returns the port of an https URL.
func portOf(raw string) (uint16, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Port(), 10, 16)
	return uint16(n), err == nil && n > 0
}
