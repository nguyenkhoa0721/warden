package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"warden/internal/hub/app"
	"warden/internal/hub/ha"
	"warden/internal/hub/store"
)

// settings are the keys of the configuration file and the environment.
var settings = map[string]string{
	"WARDEN_PUBLIC_URL":          "",
	"WARDEN_RP_ID":               "",
	"WARDEN_STATE_DIR":           "/var/lib/warden-hub",
	"WARDEN_SIGNER_SOCKET":       "/run/warden-signer/signer.sock",
	"WARDEN_HTTP_LISTEN":         "127.0.0.1:8480",
	"WARDEN_AGENT_LISTEN":        ":8443",
	"WARDEN_ENROLL_LISTEN":       ":8444",
	"WARDEN_TLS_CERT":            "",
	"WARDEN_TLS_KEY":             "",
	"WARDEN_AGENTS_BEHIND_PROXY": "false",
	"WARDEN_TRUSTED_PROXY":       "",
	"WARDEN_HUB_ID":              "",
	"WARDEN_ROLE":                "primary",
	"WARDEN_AGENT_URL":           "",
	"WARDEN_ENROLL_ADDR":         "",
	"WARDEN_HUB_ADDRESSES":       "",
	"WARDEN_ADMIN_CIDRS":         "",
	"WARDEN_RELEASE_DIR":         "/usr/local/share/warden/release",
	"WARDEN_PEER_FILE":           "",
	"WARDEN_REPLICA_CONFIG":      "",
	"WARDEN_REPLICA_DB":          "",
	"WARDEN_LITESTREAM_BINARY":   "/usr/bin/litestream",
	"WARDEN_COOLIFY_ADDR":        "", // the earlier name of WARDEN_WEBHOOK_ADDR
	"WARDEN_WEBHOOK_ADDR":        "",
	"WARDEN_RECORD_TERMINALS":    "false",
	"WARDEN_CLOUDFLARE_RANGES":   "true",
}

// config is what the program needs beyond what the hub is built from.
type config struct {
	app                     app.Config
	httpListen, agentListen string
	enrollListen            string
	tlsCert, tlsKey         string
	warnings                []string
}

const maxConfig = 64 << 10

// parseFile reads KEY=VALUE lines; "#" starts a comment line and a value may be
// in double quotes.
func parseFile(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	lines := bufio.NewScanner(io.LimitReader(r, maxConfig))
	for n := 1; lines.Scan(); n++ {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !found {
			return nil, fmt.Errorf("line %d is not KEY=VALUE", n)
		}
		if _, known := settings[key]; !known {
			return nil, fmt.Errorf("line %d: unknown setting %q", n, key)
		}
		if _, twice := out[key]; twice {
			return nil, fmt.Errorf("line %d: %s is set twice", n, key)
		}
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		out[key] = value
	}
	return out, lines.Err()
}

// secret reads a credential file. Secrets come from nowhere else.
func secret(dir, name string) ([]byte, error) {
	if dir == "" {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open credential %s: %w", name, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat credential %s: %w", name, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("credential %s must be a file that others cannot access", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return nil, fmt.Errorf("read credential %s: unreadable or too long", name)
	}
	return b, nil
}

// text is a credential that is a line of text.
func text(dir, name string) (string, error) {
	b, err := secret(dir, name)
	return strings.TrimRight(string(b), "\r\n"), err
}

func listen(key, v string) error {
	_, port, err := net.SplitHostPort(v)
	if err == nil {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	if err != nil {
		return fmt.Errorf("%s must be host:port", key)
	}
	return nil
}

func loopback(v string) bool {
	host, _, err := net.SplitHostPort(v)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func fields(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
}

// prefixes reads a list of addresses and CIDRs.
func prefixes(key, v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range fields(v) {
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an address or CIDR", key, f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func boolean(key, v string) (bool, error) {
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s is true or false", key)
}

// load reads the configuration: the file, then the environment over it, then
// the credentials.
func load(path string, environ []string) (*config, error) {
	env := map[string]string{}
	for _, e := range environ {
		key, value, _ := strings.Cut(e, "=")
		env[key] = value
	}
	if path == "" {
		path = env["WARDEN_CONFIG"]
	}
	values := map[string]string{}
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open configuration: %w", err)
		}
		defer f.Close()
		if values, err = parseFile(f); err != nil {
			return nil, fmt.Errorf("configuration %s: %w", path, err)
		}
	}
	// A misspelled setting must not pass for an unset one.
	var unknown []string
	for key, value := range env {
		if _, known := settings[key]; known {
			values[key] = value
		} else if strings.HasPrefix(key, "WARDEN_") && key != "WARDEN_CONFIG" {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, fmt.Errorf("unknown settings in the environment: %s", strings.Join(unknown, ", "))
	}
	get := func(key string) string {
		if v, ok := values[key]; ok {
			return v
		}
		return settings[key]
	}

	c := &config{httpListen: get("WARDEN_HTTP_LISTEN"), agentListen: get("WARDEN_AGENT_LISTEN"),
		enrollListen: get("WARDEN_ENROLL_LISTEN"), tlsCert: get("WARDEN_TLS_CERT"), tlsKey: get("WARDEN_TLS_KEY")}
	for key, v := range map[string]string{"WARDEN_HTTP_LISTEN": c.httpListen, "WARDEN_AGENT_LISTEN": c.agentListen,
		"WARDEN_ENROLL_LISTEN": c.enrollListen} {
		if err := listen(key, v); err != nil {
			return nil, err
		}
	}
	if (c.tlsCert == "") != (c.tlsKey == "") {
		return nil, errors.New("WARDEN_TLS_CERT and WARDEN_TLS_KEY go together")
	}
	if c.tlsCert == "" && !loopback(c.httpListen) {
		c.warnings = append(c.warnings, "the UI is served without TLS on an address that is not loopback; only a TLS proxy may reach it")
	}

	role := get("WARDEN_ROLE")
	if role != "primary" && role != "standby" {
		return nil, errors.New("WARDEN_ROLE is primary or standby")
	}
	a := &c.app
	a.PublicURL, a.RPID, a.StateDir = get("WARDEN_PUBLIC_URL"), get("WARDEN_RP_ID"), get("WARDEN_STATE_DIR")
	a.HubID, a.Standby, a.SignerSocket = get("WARDEN_HUB_ID"), role == "standby", get("WARDEN_SIGNER_SOCKET")
	a.AgentURL, a.EnrollAddr = get("WARDEN_AGENT_URL"), get("WARDEN_ENROLL_ADDR")
	a.ReleaseDir = get("WARDEN_RELEASE_DIR")
	for key, p := range map[string]string{"WARDEN_STATE_DIR": a.StateDir, "WARDEN_SIGNER_SOCKET": a.SignerSocket} {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("%s must be an absolute path", key)
		}
	}
	// Agents enroll on the port this hub listens on, at the name they will dial
	// afterwards: a web proxy may hold the public name.
	if a.EnrollAddr == "" {
		if _, port, err := net.SplitHostPort(c.enrollListen); err == nil && (port != "8444" || a.AgentURL != "") {
			if u, err := url.Parse(cmp.Or(a.AgentURL, a.PublicURL)); err == nil {
				a.EnrollAddr = net.JoinHostPort(u.Hostname(), port)
			}
		}
	}
	var err error
	if a.TrustedProxies, err = prefixes("WARDEN_TRUSTED_PROXY", get("WARDEN_TRUSTED_PROXY")); err != nil {
		return nil, err
	}
	for _, p := range a.TrustedProxies {
		if p.Bits() < 8 {
			return nil, errors.New("WARDEN_TRUSTED_PROXY is too wide")
		}
	}
	if a.AdminCIDRs, err = prefixes("WARDEN_ADMIN_CIDRS", get("WARDEN_ADMIN_CIDRS")); err != nil {
		return nil, err
	}
	for _, key := range []string{"WARDEN_WEBHOOK_ADDR", "WARDEN_COOLIFY_ADDR"} {
		from, err := prefixes(key, get(key))
		if err != nil {
			return nil, err
		}
		a.WebhookAddrs = append(a.WebhookAddrs, from...)
	}
	for _, f := range fields(get("WARDEN_HUB_ADDRESSES")) {
		ip, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("WARDEN_HUB_ADDRESSES: %q is not an address", f)
		}
		a.HubAddresses = append(a.HubAddresses, ip)
	}
	if a.RecordTerminals, err = boolean("WARDEN_RECORD_TERMINALS", get("WARDEN_RECORD_TERMINALS")); err != nil {
		return nil, err
	}
	if a.AgentsBehindProxy, err = boolean("WARDEN_AGENTS_BEHIND_PROXY", get("WARDEN_AGENTS_BEHIND_PROXY")); err != nil {
		return nil, err
	}
	if a.Outbound, err = boolean("WARDEN_CLOUDFLARE_RANGES", get("WARDEN_CLOUDFLARE_RANGES")); err != nil {
		return nil, err
	}
	if p := get("WARDEN_PEER_FILE"); p != "" {
		if a.Peer, err = app.ReadPeer(p); err != nil {
			return nil, fmt.Errorf("peer file: %w", err)
		}
	}

	dir := env["CREDENTIALS_DIRECTORY"]
	if a.MasterKey, err = secret(dir, "master-key"); err != nil {
		return nil, err
	}
	if len(a.MasterKey) != 32 {
		return nil, errors.New("the credential master-key must be a file of 32 bytes in $CREDENTIALS_DIRECTORY")
	}
	if a.PeerMasterKey, err = secret(dir, "peer-master-key"); err != nil {
		return nil, err
	}
	// The second name is the earlier one.
	for _, name := range []string{"webhook-secret", "coolify-webhook-secret"} {
		if a.WebhookSecret, err = text(dir, name); err != nil {
			return nil, err
		}
		if a.WebhookSecret != "" {
			break
		}
	}
	if a.HeartbeatURL, err = text(dir, "heartbeat-url"); err != nil {
		return nil, err
	}

	if p := get("WARDEN_REPLICA_CONFIG"); p != "" {
		binary, db := get("WARDEN_LITESTREAM_BINARY"), get("WARDEN_REPLICA_DB")
		if db == "" {
			db = filepath.Join(a.StateDir, store.CoreFile)
		}
		if !filepath.IsAbs(p) || !filepath.IsAbs(binary) || !filepath.IsAbs(db) {
			return nil, errors.New("WARDEN_REPLICA_CONFIG, WARDEN_REPLICA_DB and WARDEN_LITESTREAM_BINARY are absolute paths")
		}
		id, err := text(dir, "litestream-access-key-id")
		if err != nil {
			return nil, err
		}
		key, err := text(dir, "litestream-secret-access-key")
		if err != nil {
			return nil, err
		}
		a.Replica = &ha.Litestream{Binary: binary, ConfigPath: p, DBPath: db, Env: ha.Environment(id, key)}
		// A file that cannot be read leaves the location unknown.
		a.ReplicaPath, _ = app.ReplicaLocation(p)
		if !a.Standby && a.Peer != nil && (a.ReplicaPath == "" || a.Peer.ReplicaPath == "") {
			c.warnings = append(c.warnings,
				"cannot tell whether the other hub writes to the same replica path; each hub needs its own")
		}
	}
	return c, nil
}
