package client_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/signer"
	"warden/internal/signer/authtest"
	"warden/internal/signer/client"
)

// socket serves a new signer to the given users and returns a client for it.
func socket(t *testing.T, allowed uint32) (*client.Client, string, string) {
	t.Helper()
	// Unix socket paths are short, shorter than t.TempDir on macOS.
	dir, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	key := make([]byte, 32)
	code, err := signer.Init(dir, key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.Open(signer.Config{Dir: dir, MasterKey: key, RPID: "example.com", Origins: []string{"https://a.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	path := filepath.Join(dir, "s")
	l, err := signer.Listen(path, -1, []uint32{allowed}, log)
	if err != nil {
		t.Fatal(err)
	}
	server := s.Server(log)
	done := make(chan struct{})
	go func() { defer close(done); server.Serve(l) }()
	t.Cleanup(func() { server.Close(); <-done; s.Close() })
	return client.New(path), code, path
}

func TestOverTheSocket(t *testing.T) {
	ctx := context.Background()
	c, code, path := socket(t, uint32(os.Getuid()))
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatal(info.Mode(), err)
	}
	begin, err := c.BeginSetup(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	a := authtest.New("example.com", "https://a.example.com")
	a.UserHandle = []byte(begin.UserID)
	if _, err := c.FinishSetup(ctx, begin.Token, "owner", a.Register(begin.Challenge)); err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.MarshalOptions{Deterministic: true}.Marshal(&wardenv1.Command{
		Id: "1", ServerId: "srv", Sequence: 1,
		IssuedAt: timestamppb.Now(), ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
		Body: &wardenv1.Command_ReleaseIsolation{ReleaseIsolation: &wardenv1.ReleaseIsolation{}},
	})
	h := signer.ApprovalChallenge([][]byte{payload})
	assertion := a.Assert(h[:])
	signed, err := c.Approve(ctx, [][]byte{payload}, assertion)
	if err != nil || len(signed) != 1 {
		t.Fatal(err)
	}
	if _, err := c.Approve(ctx, [][]byte{payload}, assertion); !errors.Is(err, signer.ErrReplayed) {
		t.Fatalf("error lost on the wire: %v", err)
	}
	if _, err := c.Approve(ctx, [][]byte{make([]byte, signer.MaxApproveBody)}, assertion); !errors.Is(err, signer.ErrInvalid) {
		t.Fatalf("oversized: %v", err)
	}
	keys, err := c.Passkeys(ctx)
	if err != nil || keys.SetupNeeded || len(keys.Passkeys) != 1 {
		t.Fatal(keys, err)
	}
	if pk, err := c.PublicKeys(ctx); err != nil || pk.ApprovalKeyID != signed[0].KeyId {
		t.Fatal(pk, err)
	}
}

func TestOtherUsersAreRefused(t *testing.T) {
	c, _, _ := socket(t, uint32(os.Getuid())+1)
	if _, err := c.PublicKeys(context.Background()); err == nil {
		t.Fatal("a peer that is not allowed was served")
	}
}

// Anonymous traffic through the hub must not use up the owner's way back in.
func TestFloodDoesNotBlockRecovery(t *testing.T) {
	ctx := context.Background()
	c, code, _ := socket(t, uint32(os.Getuid()))
	begin, err := c.BeginSetup(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	a := authtest.New("example.com", "https://a.example.com")
	res, err := c.FinishSetup(ctx, begin.Token, "owner", a.Register(begin.Challenge))
	if err != nil {
		t.Fatal(err)
	}
	var limited bool
	for range 300 {
		_, err := c.PublicKeys(ctx)
		limited = limited || errors.Is(err, signer.ErrRateLimited)
		c.BeginRecovery(ctx, "WRONG")
	}
	if !limited {
		t.Fatal("other requests are not limited")
	}
	r, err := c.BeginRecovery(ctx, res.RecoveryCodes[0])
	if err != nil {
		t.Fatalf("recovery refused after a flood: %v", err)
	}
	if _, err := c.FinishRecovery(ctx, r.Token, authtest.New("example.com", "https://a.example.com").Register(r.Challenge)); err != nil {
		t.Fatal(err)
	}
}
