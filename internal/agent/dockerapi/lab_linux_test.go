//go:build lab

package dockerapi

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestLabDaemon uses one container of its own.
func TestLabDaemon(t *testing.T) {
	if exec.Command("/usr/bin/docker", "image", "inspect", "wl-busybox").Run() != nil {
		t.Skip("needs the wl-busybox image")
	}
	const name = "wl-dockerapi-ct"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := New(DefaultSocket)
	events := make(chan Event, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Events(ctx, events, func(err error) { t.Log(err) })
	}()
	defer func() { cancel(); <-done }()
	// Events asks for what happened since it was called, so a container
	// started right after is seen even before the stream is open.
	if out, err := exec.CommandContext(ctx, "/usr/bin/docker", "run", "-d", "--rm", "--name", name, "--network", "none", "wl-busybox", "/bin/busybox", "sleep", "60").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	defer exec.Command("/usr/bin/docker", "rm", "-f", name).Run()
	await := func(action string) {
		for {
			select {
			case e := <-events:
				if e.Attributes["name"] == name && e.Action == action {
					return
				}
			case <-ctx.Done():
				t.Fatal("no event", action)
			}
		}
	}
	await("start")
	if err := c.Pause(ctx, name); err != nil {
		t.Fatal(err)
	}
	await("pause")
	if err := c.Unpause(ctx, name); err != nil {
		t.Fatal(err)
	}
	ct, err := c.Inspect(ctx, name)
	if err != nil || ct.PID == 0 || ct.State != "running" {
		t.Fatal(ct, err)
	}
	st, err := c.Stats(ctx, ct.ID)
	if err != nil || st.MemoryBytes == 0 {
		t.Fatal(st, err)
	}
	t.Logf("%+v", st)
}
