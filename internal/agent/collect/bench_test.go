package collect

import (
	"context"
	"os"
	"testing"

	"warden/internal/agent/dockerapi"
)

// BenchmarkSample measures one full pass over the machine it runs on.
func BenchmarkSample(b *testing.B) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		b.Skip("needs /proc")
	}
	c := New(Options{Docker: dockerapi.New(dockerapi.DefaultSocket)})
	var processes, containers int
	b.ReportAllocs()
	for b.Loop() {
		s, err := c.Sample(context.Background(), true)
		if err != nil {
			b.Fatal(err)
		}
		processes, containers = len(c.procs), len(s.Containers)
	}
	b.ReportMetric(float64(processes), "processes")
	b.ReportMetric(float64(containers), "containers")
}

func BenchmarkSampleNoDocker(b *testing.B) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		b.Skip("needs /proc")
	}
	c := New(Options{})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Sample(context.Background(), true); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHostOnly(b *testing.B) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		b.Skip("needs /proc")
	}
	c := New(Options{})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Sample(context.Background(), false); err != nil {
			b.Fatal(err)
		}
	}
}
