// Package appsec switches CrowdSec's AppSec component, the web request filter,
// on and off.
//
// It owns two files under /etc/crowdsec and nothing else, in particular
// nothing of Coolify or Traefik. File formats follow docs.crowdsec.net
// (AppSec configuration, hooks, and the appsec data source).
package appsec

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

const (
	port    = 7422
	unit    = "crowdsec.service"
	marker  = "# Managed by Warden."
	cscli   = "/usr/bin/cscli"
	maxFile = 64 << 10
)

var collections = []string{"crowdsecurity/appsec-virtual-patching", "crowdsecurity/appsec-generic-rules"}

// Units reloads and watches a systemd unit.
type Units interface {
	Reload(ctx context.Context, unit string) error
	Active(ctx context.Context, unit string) (bool, error)
}

// Options configure a Manager. Only tests change more than Units.
type Options struct {
	Dir   string // /etc/crowdsec
	Units Units
	// Run executes cscli with fixed arguments.
	Run func(ctx context.Context, program string, args ...string) error
	// Address is where to listen: loopback or the Docker bridge.
	Address func() netip.Addr
	Dial    func(ctx context.Context, addr string) error
	// Announce is told about content before it is written; nil content
	// means removal.
	Announce func(path string, content []byte) error
	// Settle is how long CrowdSec has to come back.
	Settle time.Duration
}

// Manager applies AppSec modes.
type Manager struct{ opt Options }

// New returns a Manager.
func New(opt Options) *Manager {
	if opt.Dir == "" {
		opt.Dir = "/etc/crowdsec"
	}
	if opt.Units == nil {
		opt.Units = systemdUnits{}
	}
	if opt.Run == nil {
		opt.Run = run
	}
	if opt.Address == nil {
		opt.Address = bridgeAddress
	}
	if opt.Dial == nil {
		opt.Dial = func(ctx context.Context, addr string) error {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			return c.Close()
		}
	}
	if opt.Announce == nil {
		opt.Announce = func(string, []byte) error { return nil }
	}
	if opt.Settle == 0 {
		opt.Settle = 20 * time.Second
	}
	return &Manager{opt: opt}
}

// bridgeAddress is where Traefik's container can reach the host, without
// being reachable from outside.
func bridgeAddress() netip.Addr {
	if ifc, err := net.InterfaceByName("docker0"); err == nil {
		addrs, err := ifc.Addrs()
		if err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
					return p.Addr()
				}
			}
		}
	}
	return netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

// Files returns what Warden writes for a mode, keyed by path below the
// CrowdSec directory. It is empty for off.
func Files(mode wardenv1.AppSecMode, listen netip.Addr) (map[string][]byte, error) {
	if mode == wardenv1.AppSecMode_APP_SEC_MODE_OFF {
		return map[string][]byte{}, nil
	}
	if mode != wardenv1.AppSecMode_APP_SEC_MODE_LOG && mode != wardenv1.AppSecMode_APP_SEC_MODE_BLOCK {
		return nil, errors.New("unknown AppSec mode")
	}
	if !listen.IsLoopback() && !listen.IsPrivate() {
		return nil, errors.New("AppSec listens on loopback or the Docker bridge only")
	}
	config := marker + "\n" +
		"name: warden/appsec\n" +
		"default_remediation: ban\n" +
		"inband_rules:\n" +
		"  - crowdsecurity/base-config\n" +
		"  - crowdsecurity/vpatch-*\n" +
		"  - crowdsecurity/generic-*\n"
	if mode == wardenv1.AppSecMode_APP_SEC_MODE_LOG {
		// "allow" lets a matching request through; the match is still
		// recorded as an alert. Cancelling the event keeps it from
		// CrowdSec's scenarios, which would otherwise ban a sender that
		// matches two rules, and the firewall would then block it.
		config += "on_match:\n" +
			"  - filter: \"1 == 1\"\n" +
			"    apply:\n" +
			"      - SetRemediation(\"allow\")\n" +
			"      - CancelEvent()\n"
	}
	acquis := marker + "\n" +
		"source: appsec\n" +
		"listen_addr: " + netip.AddrPortFrom(listen, port).String() + "\n" +
		"appsec_configs:\n" +
		"  - warden/appsec\n" +
		"labels:\n" +
		"  type: appsec\n"
	return map[string][]byte{
		filepath.Join("appsec-configs", "warden-appsec.yaml"): []byte(config),
		filepath.Join("acquis.d", "warden-appsec.yaml"):       []byte(acquis),
	}, nil
}

var managed = []string{
	filepath.Join("appsec-configs", "warden-appsec.yaml"),
	filepath.Join("acquis.d", "warden-appsec.yaml"),
}

// Set puts a mode in force and says what a person still has to do. When
// CrowdSec does not accept it or does not come back, the previous files are
// restored.
func (m *Manager) Set(ctx context.Context, mode wardenv1.AppSecMode) (string, error) {
	if _, err := os.Stat(m.opt.Dir); err != nil {
		return "", errors.New("CrowdSec is not installed")
	}
	listen := m.opt.Address()
	want, err := Files(mode, listen)
	if err != nil {
		return "", err
	}
	old := map[string][]byte{}
	for _, name := range managed {
		b, err := os.ReadFile(filepath.Join(m.opt.Dir, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return "", err
		case len(b) > maxFile || !strings.HasPrefix(string(b), marker):
			return "", fmt.Errorf("%s was not written by Warden and is left alone", name)
		default:
			old[name] = b
		}
	}
	if len(want) > 0 {
		args := append([]string{"collections", "install"}, collections...)
		if err := m.opt.Run(ctx, cscli, args...); err != nil {
			return "", fmt.Errorf("install the AppSec rules: %w", err)
		}
	} else if len(old) == 0 {
		return "AppSec is off.", nil
	}

	undo := func(cause error) (string, error) {
		// The caller's time may be what ran out.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.opt.Settle+30*time.Second)
		defer cancel()
		if err := m.write(old); err != nil {
			return "", fmt.Errorf("%w; restoring the previous files also failed: %w", cause, err)
		}
		err := m.opt.Units.Reload(rctx, unit)
		if err == nil {
			err = m.healthy(rctx, "")
		}
		if err != nil {
			return "", fmt.Errorf("%w; the previous files are back but CrowdSec does not take them either: %w", cause, err)
		}
		return "", fmt.Errorf("%w; the previous files were restored", cause)
	}
	if err := m.write(want); err != nil {
		return undo(err)
	}
	// CrowdSec's unit tests the configuration before it takes it up, and keeps
	// the running one when that fails. Testing it from here does not work: the
	// test would run in the agent's sandbox, where /tmp is read-only, and in the
	// agent's memory limit, which it nearly fills.
	if err := m.opt.Units.Reload(ctx, unit); err != nil {
		return undo(fmt.Errorf("reload CrowdSec: %w", err))
	}
	address := ""
	if len(want) > 0 {
		address = netip.AddrPortFrom(listen, port).String()
	}
	if err := m.healthy(ctx, address); err != nil {
		return undo(err)
	}
	if len(want) == 0 {
		return "AppSec is off. Remove the middleware from Traefik too, or its requests to AppSec will fail.", nil
	}
	return Instructions(address), nil
}

// Instructions is the one-time work in Traefik, which Warden never does itself.
func Instructions(address string) string {
	return "AppSec listens on " + address + ". Traefik does not use it until you do this once:\n" +
		"1. On this server: cscli bouncers add traefik\n" +
		"2. In Coolify, Server > Proxy, add the Traefik plugin github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin to the static configuration.\n" +
		"3. In the dynamic configuration add a middleware with crowdsecAppsecEnabled: true, crowdsecAppsecHost: " + address +
		", and crowdsecLapiKey set to the key from step 1, then attach it to your entry point.\n" +
		"Set crowdsecAppsecUnreachableBlock and crowdsecAppsecFailureBlock to false, or every request is refused when CrowdSec is down."
}

func (m *Manager) write(files map[string][]byte) error {
	for _, name := range managed {
		p := filepath.Join(m.opt.Dir, name)
		content := files[name]
		if err := m.opt.Announce(p, content); err != nil {
			return err
		}
		if content == nil {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		tmp := p + ".warden-new"
		if err := os.WriteFile(tmp, content, 0o644); err != nil {
			return err
		}
		if err := errors.Join(os.Chmod(tmp, 0o644), os.Rename(tmp, p)); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}

// healthy waits for CrowdSec to be running, and listening when an address is
// given, and to stay so.
func (m *Manager) healthy(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, m.opt.Settle)
	defer cancel()
	tick := time.NewTicker(m.opt.Settle / 20)
	defer tick.Stop()
	good := 0
	for {
		select {
		case <-ctx.Done():
			return errors.New("CrowdSec did not come back healthy")
		case <-tick.C:
		}
		active, err := m.opt.Units.Active(ctx, unit)
		ok := err == nil && active && (address == "" || m.opt.Dial(ctx, address) == nil)
		if !ok {
			good = 0
			continue
		}
		// A reload that fails takes a moment to show.
		if good++; good >= 3 {
			return nil
		}
	}
}
