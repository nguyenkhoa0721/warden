// Command warden-signer holds the approval key and the SSH CA and signs only
// what a passkey has approved.
//
//	warden-signer init                create the keys and print a setup code
//	warden-signer passkeys            list who may approve
//	warden-signer serve [flags]       listen on the Unix socket
//
// The master key is the 32 byte systemd credential "master-key", for example
// LoadCredential=master-key:/etc/warden-signer/master-key.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"warden/internal/signer"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, log); err != nil {
		log.Error("warden-signer stopped", "error", err)
		os.Exit(1)
	}
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func run(ctx context.Context, args []string, out io.Writer, log *slog.Logger) error {
	if len(args) == 0 {
		return errors.New("usage: warden-signer init|passkeys|serve [flags]")
	}
	verb := args[0]
	fs := flag.NewFlagSet("warden-signer "+verb, flag.ContinueOnError)
	dir := fs.String("state", "/var/lib/warden-signer", "state directory")
	credential := fs.String("credential", "", "master key file (default $CREDENTIALS_DIRECTORY/master-key)")
	socket := fs.String("socket", "/run/warden-signer/signer.sock", "socket path")
	group := fs.String("socket-group", "", "group that owns the socket")
	rpID := fs.String("rp-id", "", "WebAuthn relying party ID")
	var origins, users list
	fs.Var(&origins, "origin", "allowed origin, repeatable")
	fs.Var(&users, "allow-user", "user name or ID that may connect, repeatable")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	key, err := masterKey(*credential)
	if err != nil {
		return err
	}

	switch verb {
	case "init":
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return fmt.Errorf("create state directory: %w", err)
		}
		code, err := signer.Init(*dir, key, time.Now)
		if err != nil {
			return err
		}
		// The one secret this program prints: the person setting up types it.
		_, err = fmt.Fprintf(out, "Setup code, valid for 24 hours and for one owner:\n\n    %s\n\n", code)
		return err

	case "passkeys":
		keys, err := signer.ReadPasskeys(*dir, key)
		if err != nil {
			return err
		}
		for _, p := range keys {
			fmt.Fprintf(out, "%s\t%q\t%s\t%x\t%s\n", p.UserID, p.Name, p.Role, sha256.Sum256(p.CredentialID), p.AddedAt.Format(time.RFC3339))
		}
		return nil

	case "serve":
		return serve(ctx, signer.Config{Dir: *dir, MasterKey: key, RPID: *rpID, Origins: origins}, *socket, *group, users, log)
	}
	return fmt.Errorf("unknown command %q", verb)
}

func masterKey(path string) ([]byte, error) {
	if path == "" {
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil, errors.New("no master key: set -credential or run with a systemd credential")
		}
		path = filepath.Join(dir, "master-key")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open master key: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat master key: %w", err)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("master key file is accessible to everyone (%v)", info.Mode().Perm())
	}
	key, err := io.ReadAll(io.LimitReader(f, signer.MasterKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	if len(key) != signer.MasterKeySize {
		return nil, fmt.Errorf("master key must be exactly %d bytes", signer.MasterKeySize)
	}
	return key, nil
}

func serve(ctx context.Context, cfg signer.Config, socket, group string, users []string, log *slog.Logger) error {
	gid := -1
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return fmt.Errorf("look up socket group: %w", err)
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return fmt.Errorf("group ID %q: %w", g.Gid, err)
		}
	}
	var allowed []uint32
	for _, name := range users {
		id, err := strconv.ParseUint(name, 10, 32)
		if err != nil {
			u, lookupErr := user.Lookup(name)
			if lookupErr != nil {
				return fmt.Errorf("look up allowed user: %w", lookupErr)
			}
			if id, err = strconv.ParseUint(u.Uid, 10, 32); err != nil {
				return fmt.Errorf("user ID %q: %w", u.Uid, err)
			}
		}
		allowed = append(allowed, uint32(id))
	}

	s, err := signer.Open(cfg)
	if err != nil {
		return err
	}
	defer s.Close()
	l, err := signer.Listen(socket, gid, allowed, log)
	if err != nil {
		return err
	}
	server := s.Server(log)
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	log.Info("warden-signer is listening", "socket", socket, "approval_key", s.PublicKeys().ApprovalKeyID)

	select {
	case err = <-done:
	case <-ctx.Done():
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err = server.Shutdown(stopCtx)
		<-done
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
