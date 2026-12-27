package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	refused := []string{
		"", "nonsense", "version extra", "run extra", "run --token x",
		"enroll --hub h:1 --ca-fingerprint ab",
		"enroll --hub h:1 --ca-fingerprint ab --token secret",
		"enroll --hub h:1 --ca-fingerprint ab --token-stdin --token-file f",
		"enroll --hub h:1 --ca-fingerprint ab --token-stdin secret",
		"enroll --ca-fingerprint ab --token-stdin",
		"status --state-dir=",
		"run --start",
	}
	for _, line := range refused {
		if _, err := parse(strings.Fields(line)); !errors.Is(err, errUsage) {
			t.Errorf("accepted %q: %v", line, err)
		}
	}
	o, err := parse(strings.Fields("enroll --hub h:1 --ca-fingerprint ab --token-stdin --force"))
	if err != nil || !o.tokenStdin || !o.force || o.stateDir != defaultStateDir {
		t.Fatal(o, err)
	}
	o, err = parse(strings.Fields("update-guard --start --state-dir /x"))
	if err != nil || !o.start || o.safe || o.stateDir != "/x" {
		t.Fatal(o, err)
	}
	if o, err = parse(strings.Fields("run --safe-mode")); err != nil || !o.safe {
		t.Fatal(o, err)
	}
}

func TestVersionAndStatusBeforeEnrollment(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	var out strings.Builder
	if err := run(context.Background(), []string{"version"}, nil, &out, log); err != nil || strings.TrimSpace(out.String()) == "" {
		t.Fatal(out.String(), err)
	}
	if err := run(context.Background(), []string{"status", "--state-dir", t.TempDir()}, nil, io.Discard, log); err != nil {
		t.Log(err)
	}
}
