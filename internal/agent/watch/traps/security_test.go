package traps_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	wardenv1 "warden/gen/warden/v1"
)

// The owner of a directory on the way turns it into a link elsewhere.
func TestSymlinkedParent(t *testing.T) {
	m, root, _ := manager(t)
	ctx := context.Background()
	os.MkdirAll(filepath.Join(root, "etc/cron.d"), 0o755)
	os.MkdirAll(filepath.Join(root, "home/eve"), 0o755)
	link := filepath.Join(root, "home/eve/.ssh")
	for _, target := range []string{filepath.Join(root, "etc/cron.d"), "../../etc/cron.d"} {
		os.Remove(link)
		os.Symlink(target, link)
		for _, p := range []string{"/home/eve/.ssh/key", "/home/eve/.ssh/sub/key"} {
			if err := m.Set(ctx, []*wardenv1.Trap{file("a", p, "fake")}); err == nil {
				t.Errorf("placed %s through %s", p, target)
			}
		}
		if e, _ := os.ReadDir(filepath.Join(root, "etc/cron.d")); len(e) != 0 {
			t.Fatalf("wrote through the link: %v", e)
		}
	}
	// Placed honestly, then the directory is swapped: removal stays away.
	os.Remove(link)
	os.Mkdir(link, 0o700)
	if err := m.Set(ctx, []*wardenv1.Trap{file("a", "/home/eve/.ssh/key", "fake")}); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(root, "etc/cron.d/key")
	os.WriteFile(victim, []byte("fake"), 0o644)
	os.Rename(link, link+".old")
	os.Symlink("../../etc/cron.d", link)
	if err := m.Set(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Error("removed a file through the link")
	}
}
