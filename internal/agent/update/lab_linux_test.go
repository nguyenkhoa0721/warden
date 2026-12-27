//go:build lab

package update

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLabTimer checks that systemd really runs the rollback check later, and
// not once it has been disarmed. It needs root and systemd.
func TestLabTimer(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	ctx := context.Background()
	timer := SystemdTimer{}
	t.Cleanup(func() { _ = timer.Disarm(ctx) })
	mark := filepath.Join("/run", "warden-lab-timer")
	_ = os.Remove(mark)
	t.Cleanup(func() { _ = os.Remove(mark) })

	// Twice, as after an update that follows another.
	for range 2 {
		if err := timer.Arm(ctx, 2*time.Second, "/usr/bin/touch", mark); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			if _, err := os.Stat(mark); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the timer did not fire")
			}
			<-time.After(100 * time.Millisecond)
		}
		if err := os.Remove(mark); err != nil {
			t.Fatal(err)
		}
	}

	if err := timer.Arm(ctx, 3*time.Second, "/usr/bin/touch", mark); err != nil {
		t.Fatal(err)
	}
	if err := timer.Disarm(ctx); err != nil {
		t.Fatal(err)
	}
	<-time.After(5 * time.Second)
	if _, err := os.Stat(mark); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a disarmed timer fired")
	}
}
