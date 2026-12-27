package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/dockerapi"
)

var id = strings.Repeat("ab", 32)

func write(t testing.TB, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stat(pid int, comm string, flags, cpu, start, rss int) string {
	return fmt.Sprintf("%d (%s) S 1 1 1 0 -1 %d 0 0 0 0 %d 0 0 0 20 0 1 0 %d 1000 %d 0 0\n", pid, comm, flags, cpu, start, rss)
}

type fakeDocker struct{ list []dockerapi.Container }

func (f fakeDocker) Containers(context.Context) ([]dockerapi.Container, error) { return f.list, nil }
func (f fakeDocker) Stats(context.Context, string) (dockerapi.Stats, error) {
	return dockerapi.Stats{CPUTotalNanos: 1, MemoryBytes: 7}, nil
}

// tick writes the counters as they stand after n intervals of 15 seconds.
func tick(t testing.TB, root string, n int) {
	write(t, root, "proc/stat", fmt.Sprintf("cpu  %d 0 0 %d 0 0 0 %d\ncpu0 0\ncpu1 0\n", 100+500*n, 100+400*n, 100*n))
	write(t, root, "proc/diskstats", fmt.Sprintf("8 0 sda 1 0 %d 0 1 0 %d\n8 1 sda1 1 0 99999 0 1 0 99999\n", 3000*n, 1500*n))
	write(t, root, "proc/net/dev", fmt.Sprintf("h\n lo: %d 0 0 0 0 0 0 0 %d\n eth0: %d 0 0 0 0 0 0 0 %d\n docker0: 999999 0 0 0 0 0 0 0 9\n", 9999*n, 9999*n, 1500*n, 3000*n))
	write(t, root, "proc/10/stat", stat(10, "hog) x", 0, 750*n, 5, 10))
	write(t, root, "sys/fs/cgroup/system.slice/docker-"+id+".scope/cpu.stat", fmt.Sprintf("usage_usec %d\n", 3_000_000*n))
}

func fixture(t testing.TB) string {
	root := t.TempDir()
	write(t, root, "proc/loadavg", "1.5 1 1 1/1 1\n")
	write(t, root, "proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 60 kB\n")
	write(t, root, "sys/block/sda/x", "")
	write(t, root, "proc/1/mounts", "/dev/sda1 / ext4 rw 0 0\n/dev/sda1 /bind ext4 rw 0 0\nproc /proc proc rw 0 0\noverlay /var/lib/docker/overlay2/x/merged overlay rw 0 0\n/dev/sdb /var/lib/docker/volumes ext4 rw 0 0\nhost:/x /nfs nfs rw 0 0\n/dev/sdc /mnt/a\\040b xfs rw 0 0\n")
	write(t, root, "etc/passwd", "root:x:0:0::/root:/bin/sh\nweb:x:33:33::/:/bin/false\n")
	write(t, root, "proc/10/cmdline", "hog\x00--password\x00hunter2\x00")
	write(t, root, "proc/10/status", "Uid:\t0\t33\t0\t0\n")
	write(t, root, "proc/2/stat", stat(2, "kthreadd", PFKthread, 0, 1, 0))
	write(t, root, "proc/20/stat", stat(20, "app", 0, 0, 9, 500))
	write(t, root, "proc/20/cgroup", "0::/system.slice/docker-"+id+".scope\n")
	dir := "sys/fs/cgroup/system.slice/docker-" + id + ".scope/"
	write(t, root, dir+"memory.current", "5000\n")
	write(t, root, dir+"memory.stat", "anon 1\ninactive_file 1000\n")
	tick(t, root, 0)
	return root
}

func newCollector(root string, now *time.Time) *Collector {
	return New(Options{
		Root: root, PageSize: 4096,
		Docker: fakeDocker{[]dockerapi.Container{
			{ID: id, Name: "web", Image: "nginx", State: "running", PID: 20, RestartCount: 3,
				Ports: []dockerapi.Port{{IP: "0.0.0.0", PublicPort: 8080, Protocol: "tcp"}}},
			{ID: strings.Repeat("c", 64), Name: "off", State: "exited"},
		}},
		Now:    func() time.Time { return *now },
		Statfs: func(string) (FSStat, error) { return FSStat{4096, 100, 40, 30, 200, 150}, nil },
		Interfaces: func() ([]Interface, error) {
			return []Interface{
				{Name: "lo", Loopback: true, CIDRs: []string{"127.0.0.1/8"}},
				{Name: "eth0", CIDRs: []string{"203.0.113.5/24", "10.0.0.1/8"}},
				{Name: "eth1", CIDRs: []string{"10.1.0.1/24"}},
				{Name: "br-0123456789ab"}, {Name: "veth12"}, {Name: "wg0"},
			}, nil
		},
	})
}

func TestSample(t *testing.T) {
	root := fixture(t)
	now := time.Unix(1000, 0)
	c := newCollector(root, &now)
	if _, err := c.Sample(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Second)
	tick(t, root, 1)
	s, err := c.Sample(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, got, want any) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("cpu", s.CpuPercent, float32(60))
	check("steal", s.CpuStealPercent, float32(10))
	check("load", s.Load1, 1.5)
	check("memory", s.MemoryUsedBytes, 600*1024)
	check("swap", s.SwapUsedBytes, 40*1024)
	check("disk read", s.DiskReadBytesPerSecond, 3000*512/15)
	check("net rx", s.NetRxBytesPerSecond, 100)
	check("net tx", s.NetTxBytesPerSecond, 200)
	check("disks", len(s.Disks), 2)
	check("mount", s.Disks[1].Mount, "/mnt/a b")
	check("disk total", s.Disks[0].TotalBytes, 90*4096)
	check("inodes", s.Disks[0].InodesUsedPercent, float32(25))
	check("processes", len(s.TopProcesses), 2)
	p := s.TopProcesses[0]
	check("name", p.Name, "hog) x")
	check("proc cpu", p.CpuPercent, float32(50))
	check("user", p.User, "web")
	check("command", p.Command, "hog --password ***")
	check("containers", len(s.Containers), 2)
	ct := s.Containers[0]
	check("container cpu", ct.CpuPercent, float32(20))
	check("container memory", ct.MemoryBytes, 4000)
	check("restarts", ct.RestartCount, 3)

	brief, err := c.Sample(context.Background(), false)
	if err != nil || len(brief.TopProcesses)+len(brief.Containers) != 0 {
		t.Fatal("brief sample carries detail", err)
	}
}

func TestHostInfoAndPorts(t *testing.T) {
	root := fixture(t)
	write(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	write(t, root, "proc/sys/kernel/osrelease", "6.8.0\n")
	write(t, root, "data/coolify/x", "")
	write(t, root, "var/run/docker.sock", "")
	write(t, root, "etc/ufw/ufw.conf", "# c\nENABLED=yes\n")
	write(t, root, "sys/class/net/wg0/uevent", "DEVTYPE=wireguard\n")
	write(t, root, "etc/ssh/sshd_config.d/10-port.conf", "Port 2200\n")
	write(t, root, "proc/net/tcp", "  sl\n"+
		"0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 111 1\n"+
		"1: 0100007F:1F90 0100007F:9999 01 0:0 0:0 0 0 0 112 1\n")
	write(t, root, "proc/net/udp6", "h\n0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 0:0 0:0 0 0 0 113 1\n")
	if err := os.MkdirAll(filepath.Join(root, "proc/20/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[113]", filepath.Join(root, "proc/20/fd/3")); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0)
	c := newCollector(root, &now)

	ports, err := c.ListeningPorts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range ports {
		got = append(got, fmt.Sprintf("%s %s:%d %s %s", p.Protocol, p.Address, p.Port, p.Process, p.Container))
	}
	want := "PROTOCOL_TCP 0.0.0.0:22  |PROTOCOL_UDP :::53 app web|PROTOCOL_TCP 0.0.0.0:8080  web"
	if strings.Join(got, "|") != want {
		t.Errorf("ports %q", strings.Join(got, "|"))
	}

	h, err := c.HostInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h.OsId != "ubuntu" || h.OsVersion != "24.04" || h.Kernel != "6.8.0" || h.CpuCount != 2 || h.MemoryBytes != 1024000 ||
		!h.HasDocker || !h.HasCoolify || h.SshPort != 2200 || strings.Join(h.ConflictingFirewalls, ",") != "ufw" {
		t.Errorf("host %v", h)
	}
	var kinds []wardenv1.NetworkInterface_Kind
	for _, i := range h.Interfaces {
		kinds = append(kinds, i.Kind)
	}
	if fmt.Sprint(kinds) != "[KIND_LOOPBACK KIND_PUBLIC KIND_PRIVATE KIND_DOCKER KIND_WIREGUARD]" {
		t.Errorf("kinds %v", kinds)
	}
}

func FuzzParseProc(f *testing.F) {
	f.Add([]byte(stat(1, "a) (b", 0, 1, 2, 3)))
	f.Add([]byte("0: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 0 0 1 1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ParseStat(data)
		ParseSockets(data, wardenv1.Protocol_PROTOCOL_TCP, 10)
	})
}
