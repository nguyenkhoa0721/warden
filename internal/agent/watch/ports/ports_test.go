package ports_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/ports"
	"warden/internal/core"
)

func TestPorts(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	set := func(tcp, udp string) {
		os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte(tcp), 0o644)
		os.WriteFile(filepath.Join(root, "proc/net/udp"), []byte(udp), 0o644)
	}
	row := func(port, state string) string {
		return "0: 00000000:" + port + " 00000000:0000 " + state + " 0:0 0:0 0 0 0 7 1\n"
	}
	set(row("0016", "0A"), "")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	now := time.Unix(1000, 0)
	d := ports.New(fsys, &watch.MemoryBaseline{}, func() time.Time { return now }, slog.New(slog.DiscardHandler))
	var got []string
	check := func() {
		t.Helper()
		if err := d.Check(context.Background(), func(ev *wardenv1.Event) {
			got = append(got, ev.Attributes[core.AttrProtocol]+"/"+ev.Attributes[core.AttrPort])
		}); err != nil {
			t.Fatal(err)
		}
	}
	check()
	// A new TCP listener, a UDP service, and a UDP client on an ephemeral port.
	set(row("0016", "0A")+row("1F90", "0A"), row("0035", "07")+row("9C40", "07"))
	check()
	set(row("0016", "0A"), "")
	now = now.Add(time.Minute)
	check()
	set(row("0016", "0A")+row("1F90", "0A"), "")
	check()
	if len(got) != 2 || got[0] != "tcp/8080" || got[1] != "udp/53" {
		t.Fatalf("got %v", got)
	}
	set(row("0016", "0A"), "")
	now = now.Add(time.Hour)
	check()
	set(row("0016", "0A")+row("1F90", "0A"), "")
	check()
	if len(got) != 3 {
		t.Errorf("a port that returns after an hour is new: %v", got)
	}
}

// One user opening thousands of ports does not hide root's.
func TestPortFlood(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	var table strings.Builder
	for i := range 6000 {
		fmt.Fprintf(&table, "0: 00000000:%04X 00000000:0000 0A 0:0 0:0 0 1000 0 %d 1\n", 1000+i, i)
	}
	table.WriteString("0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 7 1\n")
	os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte(table.String()), 0o644)
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	got, err := ports.Snapshot(fsys)
	if _, ok := got["tcp 0.0.0.0:22"]; err != nil || !ok || len(got) != 257 {
		t.Fatalf("%d ports, ssh %v, %v", len(got), ok, err)
	}
}
