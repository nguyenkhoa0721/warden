package runtime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/appsec"
	"warden/internal/agent/check"
	"warden/internal/agent/collect"
	"warden/internal/agent/crowdsec"
	"warden/internal/agent/dockerapi"
	"warden/internal/agent/firewall"
	"warden/internal/agent/mesh"
	"warden/internal/agent/remediate"
	"warden/internal/agent/respond"
	"warden/internal/agent/update"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/accounts"
	"warden/internal/agent/watch/files"
	"warden/internal/agent/watch/jobs"
	"warden/internal/agent/watch/login"
	"warden/internal/agent/watch/ports"
	"warden/internal/agent/watch/process"
	"warden/internal/agent/watch/traps"
)

// HostOptions are what the installer may set about this machine.
type HostOptions struct {
	Binary           string // /usr/local/bin/warden-agent
	FwBinary         string // /usr/local/bin/warden-fw
	ReleaseKeyFile   string
	RestartAllowlist []string
	CrowdSecURL      string
	CrowdSecKeyFile  string
}

// MeshDir is where the mesh keeps its key.
func MeshDir(stateDir string) string { return filepath.Join(stateDir, "mesh") }

// HostInfo describes this server, with what only the agent's parts know.
func HostInfo(ctx context.Context, c *collect.Collector, meshKey string, sshPorts []uint16) (*wardenv1.HostInfo, error) {
	info, err := c.HostInfo(ctx)
	if info != nil {
		info.WireguardPublicKey = meshKey
		if len(sshPorts) > 0 {
			info.SshPort = uint32(sshPorts[0])
		}
		info.SshHostKeys = hostKeys(sshdDir)
	}
	return info, err
}

const (
	sshdDir     = "/etc/ssh"
	maxHostKeys = 8
	maxHostKey  = 16 << 10
)

// hostKeys reads the public halves of sshd's host keys, so that the hub can
// tell whether a terminal reached this server. Only regular files named as
// public keys are read, and only what parses as one is sent, without its
// comment.
func hostKeys(dir string) []string {
	paths, err := filepath.Glob(filepath.Join(dir, "ssh_host_*_key.pub"))
	if err != nil {
		return nil
	}
	var keys []string
	for _, p := range paths {
		if len(keys) == maxHostKeys {
			break
		}
		if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() {
			continue
		}
		b, err := readFile(p, maxHostKey)
		if err != nil {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			continue
		}
		keys = append(keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
	}
	return keys
}

// LocalSSHPorts lists the ports sshd listens on right now.
func LocalSSHPorts(ctx context.Context) []uint16 { return (&sshdPorts{}).ports(ctx, true) }

// Open builds the agent for this machine from its parts. A part the machine
// cannot run is left out and its commands fail.
func Open(cfg Config, host HostOptions) (*Agent, error) {
	a, err := New(cfg, Deps{})
	if err != nil {
		return nil, err
	}
	log, now := a.log, a.now
	ssh := &sshdPorts{}
	var deps Deps
	deps.SSHListen = func(ctx context.Context) []netip.AddrPort { return ssh.addrs(ctx, false) }

	var docker *dockerapi.Client
	if _, err := os.Stat(dockerapi.DefaultSocket); err == nil {
		docker = dockerapi.New(dockerapi.DefaultSocket)
	}
	copts := collect.Options{Log: log}
	ropts := respond.Options{
		Units: systemdUnits(), History: freezeHistory{filepath.Join(cfg.StateDir, "freezes.json")},
		Emit:             a.queueEvent,
		RestartAllowlist: host.RestartAllowlist, Now: now, Log: log,
	}
	if docker != nil {
		copts.Docker, ropts.Containers = docker, docker
	}
	collector := collect.New(copts)
	if goruntime.GOOS == "linux" {
		responder := respond.New(ropts)
		deps.Responder = responder
		// Essential: a freeze must end on time in safe mode too.
		a.AddModule(Module{Name: "freeze_expiry", Essential: true, Run: func(ctx context.Context) error {
			responder.Run(ctx)
			return ctx.Err()
		}})
	}
	deps.Ports = collector.ListeningPorts

	fw, err := firewall.New(firewall.Options{StateDir: cfg.StateDir, RollbackBinary: host.FwBinary, Logger: log,
		TimerStarted: func(unit string, within time.Duration) {
			if err := a.own.CreatedUnit(unit, within+unitSlack); err != nil {
				log.Warn("rollback units not announced", "error", err)
			}
		},
		LocalAccess: func() firewall.Access {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			access := firewall.Access{SSHPorts: ssh.ports(ctx, true)}
			for _, h := range a.HubHosts() {
				for _, s := range h.GetAddresses() {
					if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
						access.HubAddrs = append(access.HubAddrs, ip)
					}
				}
			}
			return access
		}})
	if err != nil {
		log.Error("no firewall on this server", "error", err)
	} else {
		deps.Firewall = fw
		a.AddModule(Module{Name: "firewall", Essential: true, Run: fw.Run})
		moved := &closedSSH{status: fw.Status, emit: a.Emit,
			ports: func(ctx context.Context) []uint16 { return ssh.ports(ctx, false) }}
		tracking := &conntrackWatch{usage: fw.Conntrack, giveUp: fw.StopObserving, emit: a.Emit}
		a.AddModule(Module{Name: "net_watch", Essential: true, Run: func(ctx context.Context) error {
			return watchEvery(ctx, netWatchPeriod, log, moved.check, tracking.check)
		}})
	}
	if fw != nil {
		// The client only connects when used, so Docker may come later.
		networks := dockerapi.New(dockerapi.DefaultSocket)
		a.AddModule(Module{Name: "bridges", Essential: true, Run: func(ctx context.Context) error {
			return trustBridges(ctx, networks, fw, time.Second, 5*time.Minute, log)
		}})
	}
	a.AddModule(Module{Name: "events", Essential: true, Run: func(ctx context.Context) error {
		a.emitter.Run(ctx)
		return nil
	}})

	var meshKey string
	if m, err := mesh.New(MeshDir(cfg.StateDir), log); err != nil {
		log.Warn("no mesh on this server", "error", err)
	} else {
		deps.Mesh, meshKey = m, m.PublicKey()
		a.AddModule(Module{Name: "mesh", Run: m.Run})
	}
	deps.Host = func(ctx context.Context) (*wardenv1.HostInfo, error) {
		return HostInfo(ctx, collector, meshKey, ssh.ports(ctx, false))
	}

	root, err := watch.OpenFS("/")
	if err != nil {
		return nil, err
	}
	base := a.Baseline()
	trapped := &traps.Manager{FS: root, State: base, Now: now, Logger: log, MeshAddr: meshAddr}
	deps.Traps = trapped
	// Every watcher reports through the traps, which recognise their own.
	emit := trapped.Filter(a.Emit)
	watcher := func(w watch.Watcher) {
		a.AddModule(Module{Name: w.Name(), Run: func(ctx context.Context) error { return w.Run(ctx, emit) }})
	}
	watcher(trapped)
	watcher(accounts.New(root, base, now, log))
	watcher(&files.Watcher{FS: root, Baseline: base, Now: now, Logger: log})
	watcher(jobs.New(root, base, now, log))
	watcher(ports.New(root, base, now, log))
	watcher(&login.Watcher{FS: root, Cursors: login.FileCursor{Path: filepath.Join(cfg.StateDir, "login.cursor")}, Now: now, Logger: log})
	watcher(&process.Watcher{FS: root, Baseline: base, Now: now, Logger: log, MiningPorts: miningPorts})
	watcher(process.NewModules(root, base, now, log))
	if docker != nil {
		watcher(&process.Containers{Source: &dockerSource{docker: docker, retry: 30 * time.Second, log: log}})
	}

	a.baseline.now = now
	options := check.Options{FS: root, Baseline: referenceView{a.baseline}, Now: now, Logger: log}
	if docker != nil {
		options.Docker = docker
	}
	checks := check.New(options)
	deps.Checks = datedChecks{checks, a.baseline}
	if goruntime.GOOS == "linux" {
		deps.Remediator = remediate.New(remediate.Options{
			StateDir: cfg.StateDir, Systemd: remediate.NewSystemd(), Pending: checks.PendingSecurityUpdates,
			Own: a.own, Now: now, Log: log,
			Started: func(unit string, within time.Duration) {
				// There is no timer, only the service, whose file is what
				// gets recorded.
				name := strings.TrimSuffix(unit, ".service")
				if err := a.own.CreatedUnit(name, within+unitSlack); err != nil {
					log.Debug("update unit not fully announced", "error", err)
				}
			},
		})
	}

	a.AddModule(Module{Name: "metrics", Run: func(ctx context.Context) error {
		collector.Run(ctx, a.AddMetrics)
		return nil
	}})
	if fw != nil {
		a.AddModule(Module{Name: "traffic", Run: func(ctx context.Context) error {
			return every(ctx, time.Minute, func() error {
				obs, err := fw.Observations(ctx)
				a.AddTraffic(obs)
				return err
			})
		}})
	}
	if host.CrowdSecKeyFile != "" && deps.Firewall != nil {
		a.AddModule(Module{Name: "crowdsec", Run: func(ctx context.Context) error {
			// CrowdSec may be installed after the agent started.
			for {
				if _, err := os.Stat(host.CrowdSecKeyFile); !errors.Is(err, fs.ErrNotExist) {
					break
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Minute):
				}
			}
			client, err := crowdsec.New(crowdsec.Options{URL: host.CrowdSecURL, KeyFile: host.CrowdSecKeyFile, Now: now, Log: log})
			if err != nil {
				return err
			}
			return client.Run(ctx, a.bans.fromCrowdSec)
		}})
	}

	deps.AppSec = appsec.New(appsec.Options{Announce: func(path string, content []byte) error {
		if content == nil {
			return a.own.Removes(path)
		}
		return a.own.Wrote(path, content, 0o644)
	}})

	key, err := update.PublicKey(host.ReleaseKeyFile)
	if err != nil {
		log.Warn("self-update is disabled", "error", err)
		key = ed25519.PublicKey(nil)
	}
	deps.Updater = NewUpdater(cfg.StateDir, host, cfg.Version, key, a.FetchRelease, a.own)
	a.SetDeps(deps)
	return a, nil
}

// NewUpdater builds the updater the agent and its guard share.
func NewUpdater(stateDir string, host HostOptions, current string, key ed25519.PublicKey, fetch func(context.Context, string) (io.ReadCloser, error), own *OwnWrites) *update.Updater {
	return update.New(update.Options{
		StateDir: stateDir, Binary: host.Binary, FwBinary: host.FwBinary, Arch: goruntime.GOARCH,
		Current: current, Key: key, Fetch: fetch, Timer: announcedTimer{update.SystemdTimer{}, own}, Announce: own.WroteHash,
		Probe: probeVersion,
	})
}

// probeVersion runs a staged binary that has already been verified.
func probeVersion(ctx context.Context, program string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "version")
	var out bounded
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out.b)), nil
}

func every(ctx context.Context, d time.Duration, f func() error) error {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := f(); err != nil {
				return err
			}
		}
	}
}

// meshAddr is this server's address on the mesh, if it has one.
func meshAddr() netip.Addr {
	ifc, err := net.InterfaceByName(mesh.Interface)
	if err != nil {
		return netip.Addr{}
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// miningPorts are the remote ports mining pools listen on by convention. Only
// ports that ordinary services do not use are here: a connection to one raises
// a warning by itself.
var miningPorts = []uint16{3333, 14433, 14444}

// announcedTimer tells the job watcher about the update guard's units.
type announcedTimer struct {
	update.Timer
	own *OwnWrites
}

func (t announcedTimer) Arm(ctx context.Context, after time.Duration, program string, args ...string) error {
	if err := t.Timer.Arm(ctx, after, program, args...); err != nil {
		return err
	}
	// Unannounced units are only reported as new jobs: no reason to give up
	// the update.
	if err := t.own.CreatedUnit(update.GuardUnit, after+unitSlack); err != nil {
		slog.Default().Warn("update guard not announced", "error", err)
	}
	return nil
}
