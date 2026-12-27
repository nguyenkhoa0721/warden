package dockerapi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	// Unix socket paths are short on macOS; t.TempDir can be too long.
	dir, err := os.MkdirTemp("", "d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return New(path)
}

func TestContainers(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			io.WriteString(w, `[{"Id":"abc","Names":["/web"],"Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp","IP":"0.0.0.0"},{"PrivatePort":9}]},{"Id":"gone"}]`)
		case "/containers/abc/json":
			io.WriteString(w, `{"Id":"abc","Name":"/web","RestartCount":2,"State":{"Status":"running","Pid":42},"Config":{"Image":"nginx","Env":["SECRET=1"]},"HostConfig":{"Privileged":true}}`)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "web" || got[0].PID != 42 || got[0].RestartCount != 2 || !got[0].Privileged || len(got[0].Ports) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestErrors(t *testing.T) {
	ctx := context.Background()
	absent := New(filepath.Join(t.TempDir(), "none.sock"))
	if _, err := absent.Containers(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("absent: %v", err)
	}
	if err := absent.Pause(ctx, "abc"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("absent pause: %v", err)
	}
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/big/json":
			io.WriteString(w, `{"Id":"`+strings.Repeat("a", maxResponseBytes)+`"}`)
		case "/containers/busy/pause":
			w.WriteHeader(http.StatusConflict)
		default:
			http.NotFound(w, r)
		}
	})
	if _, err := c.Inspect(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := c.Inspect(ctx, "big"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("big: %v", err)
	}
	if err := c.Pause(ctx, "busy"); err == nil {
		t.Error("conflict accepted")
	}
	for _, id := range []string{"", "../x", "a/b", "a?b", ".."} {
		if err := c.Unpause(ctx, id); !errors.Is(err, ErrBadID) {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestEventsReconnectAndResume(t *testing.T) {
	var calls atomic.Int32
	future := time.Now().Add(time.Hour).UnixNano()
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		line := func(action string, at int64) {
			io.WriteString(w, `{"Action":"`+action+`","Actor":{"ID":"abc","Attributes":{"name":"web"}},"timeNano":`+itoa(at)+"}\n")
		}
		switch n {
		case 1:
			line("start", future)
		default:
			line("start", future) // Docker repeats the event at "since"
			line("exec_start: sh -c id", future+1)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out := make(chan Event)
	done := make(chan error)
	go func() { done <- c.Events(ctx, out, nil) }()
	first, second := <-out, <-out
	if first.Action != "start" || second.Action != "exec_start" || second.Detail != "sh -c id" {
		t.Fatalf("got %+v %+v", first, second)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
