// Command warden-hub is the hub: the web UI and its API, the agents' endpoint
// and the MCP server.
//
// It is configured by KEY=VALUE settings in a file named by -config or
// WARDEN_CONFIG and in the environment, which wins. Secrets are files in
// $CREDENTIALS_DIRECTORY; master-key, 32 bytes, is required.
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

	"warden/internal/hub/app"
	"warden/internal/signer/client"
	"warden/internal/version"
)

const usage = `usage: warden-hub <command> [-config file]

  run       serve the hub (also: serve)
  init      create the hub's identity and database and write peer.json
  backup    copy the databases into a new directory: backup -out dir
  version   print the version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "warden-hub:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "configuration file")
	var out *string
	switch command {
	case "version":
		_, err := fmt.Fprintln(stdout, version.Version)
		return err
	case "backup":
		out = flags.String("out", "", "directory to create the backup in")
	case "run", "serve", "init":
	default:
		return errors.New(usage)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	c, err := load(*path, environ)
	if err != nil {
		return err
	}
	switch command {
	case "init":
		return initialise(ctx, c, stdout)
	case "backup":
		return app.Backup(ctx, c.app, *out)
	}
	return serve(ctx, c, slog.New(slog.NewJSONHandler(stderr, nil)), nil)
}

func initialise(ctx context.Context, c *config, stdout io.Writer) error {
	keys, err := client.New(c.app.SignerSocket).PublicKeys(ctx)
	if err != nil {
		return fmt.Errorf("reach warden-signer: %w", err)
	}
	fingerprint, peer, err := app.Init(ctx, c.app, keys)
	if err != nil {
		return err
	}
	for _, w := range c.warnings {
		if _, err := fmt.Fprintln(stdout, "warning:", w); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(stdout, "CA fingerprint: %s\nfor the other hub: %s\n", fingerprint, peer)
	return err
}
