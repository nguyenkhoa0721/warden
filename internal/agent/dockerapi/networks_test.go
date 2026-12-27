package dockerapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBridgeNamesAndChanges(t *testing.T) {
	dir, err := os.MkdirTemp("", "d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/networks" {
			fmt.Fprint(w, `[{"Options":{"com.docker.network.bridge.name":"coolify0"}},{"Options":{}},{"Options":null}]`)
			return
		}
		fmt.Fprintln(w, `{"Type":"network","Action":"create"}`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := New(filepath.Join(dir, "s"))

	names, err := c.BridgeNames(context.Background())
	if err != nil || !slices.Equal(names, []string{"coolify0"}) {
		t.Fatal(names, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err = c.NetworkChanges(ctx, func() {
		if calls++; calls == 2 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || calls != 2 {
		t.Fatal(calls, err)
	}
}
