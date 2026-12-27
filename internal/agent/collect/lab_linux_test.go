//go:build lab

package collect

import (
	"context"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/dockerapi"
)

// TestLabReadsThisMachine only reads.
func TestLabReadsThisMachine(t *testing.T) {
	ctx := context.Background()
	docker := dockerapi.New(dockerapi.DefaultSocket)
	c := New(Options{Docker: docker})
	if _, err := c.Sample(ctx, true); err != nil {
		t.Fatal(err)
	}
	// A rate needs time to pass between two readings.
	time.Sleep(time.Second)
	s, err := c.Sample(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if s.MemoryTotalBytes == 0 || len(s.Disks) == 0 || len(s.TopProcesses) == 0 {
		t.Fatalf("incomplete sample: %v", s)
	}
	var running *wardenv1.ContainerSample
	for _, ct := range s.Containers {
		if ct.State == "running" {
			running = ct
			if ct.MemoryBytes == 0 {
				t.Errorf("no memory for %s", ct.Name)
			}
			// The cgroup files must be what was read, not the Stats API.
			st, ok := c.containers[ct.Id]
			if _, _, fromCgroup := c.cgroupUsage(ct.Id, st.cgroup); !ok || !fromCgroup {
				t.Errorf("%s: cgroup %q not used", ct.Name, st.cgroup)
			}
		}
	}
	h, err := c.HostInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := c.ListeningPorts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("cpu %.1f mem %d disks %v", s.CpuPercent, s.MemoryUsedBytes, s.Disks)
	t.Logf("running container: %v", running)
	t.Logf("top: %v", s.TopProcesses[:min(3, len(s.TopProcesses))])
	t.Logf("host: %v", h)
	t.Logf("ports: %v", ports)
}
