// Command warden-agent protects one server and reports to its hub.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"warden/internal/agent/collect"
	"warden/internal/agent/mesh"
	agent "warden/internal/agent/runtime"
	"warden/internal/agent/update"
	"warden/internal/signer/sshprincipal"
	"warden/internal/version"
)

const usage = `usage:
  warden-agent run [--safe-mode] [--state-dir DIR]
  warden-agent enroll --hub HOST:PORT --ca-fingerprint HEX (--token-stdin | --token-file FILE) [--force] [--state-dir DIR]
  warden-agent status [--state-dir DIR]
  warden-agent version
`

const (
	defaultStateDir = "/var/lib/warden"
	binaryPath      = "/usr/local/bin/warden-agent"
	fwPath          = "/usr/local/bin/warden-fw"
	releaseKeyFile  = "/etc/warden/release.pub"
	memoryLimit     = 40 << 20
)

var errUsage = errors.New("bad arguments")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, log)
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	case errors.Is(err, agent.ErrRestart):
		log.Info("restarting")
	case err != nil:
		log.Error("warden-agent", "error", err)
		os.Exit(1)
	}
}

type options struct {
	command     string
	stateDir    string
	hub         string
	fingerprint string
	tokenFile   string
	tokenStdin  bool
	force       bool
	safe        bool
	start       bool // update-guard: the service is about to start
}

func parse(args []string) (options, error) {
	o := options{stateDir: defaultStateDir}
	if len(args) == 0 {
		return o, errUsage
	}
	o.command = args[0]
	flags := flag.NewFlagSet(o.command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	switch o.command {
	case "run":
		flags.BoolVar(&o.safe, "safe-mode", false, "")
	case "enroll":
		flags.StringVar(&o.hub, "hub", "", "")
		flags.StringVar(&o.fingerprint, "ca-fingerprint", "", "")
		flags.StringVar(&o.tokenFile, "token-file", "", "")
		flags.BoolVar(&o.tokenStdin, "token-stdin", false, "")
		flags.BoolVar(&o.force, "force", false, "")
	case "status", "update-guard":
	case "version":
		if len(args) > 1 {
			return o, errUsage
		}
		return o, nil
	default:
		return o, errUsage
	}
	flags.StringVar(&o.stateDir, "state-dir", defaultStateDir, "")
	if o.command == "update-guard" {
		flags.BoolVar(&o.start, "start", false, "")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 || o.stateDir == "" {
		return o, errUsage
	}
	if o.command == "enroll" && (o.hub == "" || o.fingerprint == "" || o.tokenStdin == (o.tokenFile != "")) {
		return o, errUsage
	}
	return o, nil
}

func run(ctx context.Context, args []string, stdin io.Reader, out io.Writer, log *slog.Logger) error {
	o, err := parse(args)
	if err != nil {
		return err
	}
	switch o.command {
	case "version":
		_, err = fmt.Fprintln(out, version.Version)
		return err
	case "status":
		return agent.WriteStatus(out, o.stateDir)
	case "enroll":
		return enroll(ctx, o, stdin, out, log)
	case "update-guard":
		return guard(ctx, o, log)
	}
	return serve(ctx, o, log)
}

func enroll(ctx context.Context, o options, stdin io.Reader, out io.Writer, log *slog.Logger) error {
	fingerprint, err := agent.ParseFingerprint(o.fingerprint)
	if err != nil {
		return err
	}
	source := stdin
	if o.tokenFile != "" {
		f, err := os.Open(o.tokenFile)
		if err != nil {
			return err
		}
		defer f.Close()
		source = f
	}
	token, err := io.ReadAll(io.LimitReader(source, 1024))
	if err != nil {
		return fmt.Errorf("read the token: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var meshKey string
	if m, err := mesh.New(agent.MeshDir(o.stateDir), log); err == nil {
		meshKey = m.PublicKey()
	}
	host, err := agent.HostInfo(ctx, collect.New(collect.Options{Log: log}), meshKey, agent.LocalSSHPorts(ctx))
	if err != nil {
		log.Warn("describe host", "error", err)
	}
	id, already, err := agent.Enroll(ctx, agent.EnrollOptions{
		Hub: o.hub, Fingerprint: fingerprint, Token: strings.TrimSpace(string(token)),
		StateDir: o.stateDir, SSHDir: sshprincipal.Dir, Force: o.force, Host: host,
	})
	if err != nil {
		return err
	}
	if already {
		_, err = fmt.Fprintf(out, "already enrolled as %s\n", id)
	} else {
		_, err = fmt.Fprintf(out, "enrolled as %s\n", id)
	}
	return err
}

func hostOptions() agent.HostOptions {
	h := agent.HostOptions{
		Binary: binaryPath, FwBinary: fwPath, ReleaseKeyFile: releaseKeyFile,
		CrowdSecURL: os.Getenv("WARDEN_CROWDSEC_URL"), CrowdSecKeyFile: os.Getenv("WARDEN_CROWDSEC_KEY_FILE"),
	}
	for _, u := range strings.Split(os.Getenv("WARDEN_RESTART_ALLOWLIST"), ",") {
		if u = strings.TrimSpace(u); u != "" {
			h.RestartAllowlist = append(h.RestartAllowlist, u)
		}
	}
	return h
}

// guard is run by systemd, from the previous binary, while an update is new.
func guard(ctx context.Context, o options, log *slog.Logger) error {
	u := agent.NewUpdater(o.stateDir, hostOptions(), version.Version, nil, nil, agent.NewOwnWrites(o.stateDir))
	rolled, err := u.Guard(o.start)
	if err != nil || !rolled {
		return err
	}
	log.Warn("the new version did not reach the hub; the previous one is back")
	if o.start {
		return nil
	}
	return update.RestartAgent(ctx)
}

func serve(ctx context.Context, o options, log *slog.Logger) error {
	// Applications come first: few threads and a soft ceiling on the heap.
	runtime.GOMAXPROCS(min(runtime.NumCPU(), 2))
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memoryLimit)
	}
	debug.SetGCPercent(50)
	a, err := agent.Open(agent.Config{
		StateDir: o.stateDir, Version: version.Version, Logger: log, SafeMode: o.safe,
		NotifySocket: os.Getenv("NOTIFY_SOCKET"), Watchdog: agent.WatchdogInterval(os.Getenv),
	}, hostOptions())
	if err != nil {
		return err
	}
	return a.Run(ctx)
}
