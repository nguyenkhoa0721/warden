package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

func FuzzDecodeArgs(f *testing.F) {
	for _, seed := range []string{``, `{}`, `null`, `[]`, `{"server_id":"a","limit":1}`, `{"rules":[{"source":{"type":"any"}}]}`,
		`{"server_ids":["a"],"pid":1e99,"reason":"\u0000"}`, `{"a":1}{"b":2}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, tl := range catalogue {
			in, err := decodeArgs(tl.params, json.RawMessage(raw))
			if err != nil {
				continue
			}
			for name := range in {
				if !slices.ContainsFunc(tl.params, func(p param) bool { return p.name == name }) {
					t.Fatalf("%s accepted %q", tl.name, name)
				}
			}
		}
		redactArguments(json.RawMessage(raw))
	})
}

type blocking struct {
	Ops
	entered chan struct{}
}

func (b blocking) Servers(ctx context.Context, _ ops.Actor) ([]ops.Server, error) {
	b.entered <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (b blocking) RecordAICall(context.Context, ops.Actor, string, string, string) error { return nil }

func TestConcurrencyAndTimeout(t *testing.T) {
	s := &Server{limits: Limits{ClientConcurrent: 1, Concurrent: 2}, global: make(chan struct{}, 2), running: map[string]int{}}
	release, ok := s.slot("a")
	if !ok {
		t.Fatal("first request refused")
	}
	if _, ok := s.slot("a"); ok {
		t.Error("client limit not enforced")
	}
	other, ok := s.slot("b")
	if !ok {
		t.Fatal("another client refused")
	}
	if _, ok := s.slot("c"); ok {
		t.Error("global limit not enforced")
	}
	release()
	other()
	if len(s.global) != 0 || len(s.running) != 0 {
		t.Error("slots leaked")
	}

	b := blocking{entered: make(chan struct{}, 1)}
	s.cfg.Ops = b
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	tl := catalogue[0]
	res, err := s.call(ctx, ops.Actor{Level: store.AIRead}, map[string]*tool{tl.name: tl}, tl.name, nil)
	if err != nil || !res.IsError {
		t.Errorf("a call that ran out of time: %v %v", res, err)
	}
}

func TestLimitersAreBounded(t *testing.T) {
	l := limiters{rate: 1, burst: 1}
	for i := range 3 * maxLimiters {
		l.get(time.Unix(int64(i), 0).String())
	}
	if len(l.m) > maxLimiters+1 {
		t.Errorf("%d limiters", len(l.m))
	}
}

func TestRenderBounds(t *testing.T) {
	long := strings.Repeat("y ", 400)
	rows := make([]map[string]any, maxList+1)
	for i := range rows {
		rows[i] = map[string]any{"id": "a", "new_field": long}
	}
	out, err := render(map[string]any{"items": rows}, nil)
	if err != nil || len(out) > maxResult || !strings.Contains(string(out), `"truncated":true`) {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
	// A field nobody listed is server data.
	if !strings.Contains(string(out), `{"id":"a","untrusted":{"new_field":`) {
		t.Errorf("%.200s", out)
	}
	short := slices.Repeat([]string{strings.Repeat("z", 40)}, maxList)
	wide := map[string]any{}
	for i := range maxKeys {
		wide["k"+string(rune('a'+i%26))+string(rune('a'+i/26))] = short
	}
	if _, err := render(map[string]any{"untrusted": wide}, nil); !errors.Is(err, errTooLarge) {
		t.Errorf("oversized result: %v", err)
	}
}

func TestScrub(t *testing.T) {
	for in, want := range map[string]string{
		"a\x00b\u200bc\U000E0041d\u2028e":                   "a bcd e",
		"mysql://u:pw@db/x":                                 "mysql://[redacted]@db/x",
		"run --password s3cret now":                         "run --password [redacted] now",
		"AWS_SECRET_ACCESS_KEY=abc123":                      "AWS_SECRET_ACCESS_KEY=[redacted]",
		"key AKIAABCDEFGHIJKLMNOP":                          "key [redacted]",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA":         "[redacted]",
		"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b0b": "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b0b",
	} {
		if got := scrub(in, 500); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
