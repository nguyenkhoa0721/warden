// Command warden-fw loads the confirmed firewall at boot and rolls back an
// unconfirmed one. It needs neither the agent nor the network.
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
	"syscall"
	"time"

	"warden/internal/agent/firewall"
)

const usage = `usage:
  warden-fw boot [--state-dir DIR]
  warden-fw rollback --revision N [--state-dir DIR]
`

var errUsage = errors.New("bad arguments")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	err := run(ctx, os.Args[1:], log)
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	case err != nil:
		log.Error("warden-fw", "error", err)
		os.Exit(1)
	}
}

type command struct {
	name     string
	stateDir string
	revision uint64
}

func parse(args []string) (command, error) {
	var c command
	if len(args) == 0 || args[0] != "boot" && args[0] != "rollback" {
		return c, errUsage
	}
	c.name = args[0]
	flags := flag.NewFlagSet(c.name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&c.stateDir, "state-dir", firewall.DefaultStateDir, "")
	if c.name == "rollback" {
		flags.Uint64Var(&c.revision, "revision", 0, "")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 || c.stateDir == "" {
		return c, errUsage
	}
	if c.name == "rollback" && c.revision == 0 {
		return c, errUsage
	}
	return c, nil
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	c, err := parse(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m, err := firewall.New(firewall.Options{StateDir: c.stateDir, Logger: log})
	if err != nil {
		return err
	}
	if c.name == "rollback" {
		// Confirmed in the meantime: the timer has nothing left to do.
		if err := m.Rollback(ctx, c.revision); err != nil && !errors.Is(err, firewall.ErrConfirmed) {
			return err
		}
		return nil
	}
	result, err := m.Boot(ctx)
	log.Info("boot finished", "source", string(result.Source), "isolated", result.Isolated)
	return err
}
