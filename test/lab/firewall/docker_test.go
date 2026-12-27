//go:build lab

package firewalllab

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
)

// This one test uses the machine's own namespace, where Docker runs. The
// machine's uplink is trusted so that filtering cannot cut the lab off; the
// outside world is a namespace behind a veth.
func TestDockerPublishedPorts(t *testing.T) {
	if os.Getenv("WFW_HOST") == "" {
		t.Skip("runs with WFW_HOST=1")
	}
	if loaded("warden") || loaded("warden_isolate") {
		t.Fatal("Warden tables already exist on this machine")
	}
	cleanup := func() {
		_, _ = sh("nft", "delete", "table", "inet", "warden")
		_, _ = sh("docker", "rm", "-f", "wfw-web", "wfw-db", "wfw-early", "wfw-boot")
		_, _ = sh("docker", "network", "rm", "wfw-net", "wfw-late", "wfw-early", "wfw-boot")
		_, _ = sh("ip", "netns", "del", "wfw-outside")
		_, _ = sh("ip", "link", "del", "wfw-wan")
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := sh("docker", "image", "inspect", "wl-busybox"); err != nil {
		out, err := sh("sh", "-c", `d=$(mktemp -d); mkdir -p $d/bin $d/www; cp "$(command -v busybox)" $d/bin/; ln -s busybox $d/bin/sh; echo hi >$d/www/index.html; tar -C $d -c . | docker import - wl-busybox; rm -rf $d`)
		if err != nil {
			t.Fatal(out)
		}
	}
	must("ip netns add wfw-outside")
	must("ip link add wfw-wan type veth peer name e0 netns wfw-outside")
	must("ip addr add 198.51.100.1/24 dev wfw-wan")
	must("ip link set wfw-wan up")
	must("ip -n wfw-outside addr add " + outside + "/24 dev e0")
	must("ip -n wfw-outside addr add " + admin + "/24 dev e0")
	must("ip -n wfw-outside link set e0 up")
	must("docker network create wfw-net")
	web := func(name, port string) {
		must("docker run -d --name " + name + " --network wfw-net -p " + port + ":80 wl-busybox busybox httpd -f -p 80 -h /www")
	}
	web("wfw-web", "18081")
	web("wfw-db", "15432")
	site := exec.Command("ip", "netns", "exec", "wfw-outside", "python3", "-I", "-m", "http.server", "17000", "--directory", t.TempDir())
	if err := site.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = site.Process.Kill(); _ = site.Wait() })

	get := func(source, port string) bool {
		_, err := sh("ip", "netns", "exec", "wfw-outside", "curl", "-s", "-m", "1", "-o", "/dev/null", "--interface", source, "http://198.51.100.1:"+port+"/")
		return err == nil
	}
	ctr := func(url string) bool {
		_, err := sh("docker", "exec", "wfw-web", "busybox", "wget", "-q", "-T", "2", "-O", "/dev/null", url)
		return err == nil
	}
	eventually(t, "published ports answer before the firewall", 5*time.Second, func() bool {
		return get(outside, "18081") && get(outside, "15432")
	})

	state := t.TempDir()
	m, err := firewall.New(firewall.Options{StateDir: state, RollbackBinary: os.Getenv("WARDEN_FW"), ExtraTrusted: []string{"eth0"}})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the outside site answers before the firewall", 10*time.Second, func() bool {
		return ctr("http://198.51.100.2:17000/")
	})
	// A server just added is observed, which changes nothing for Docker.
	if err := m.Reconcile(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if !observing() {
		t.Fatal("no observing ruleset")
	}
	if !get(outside, "18081") || !get(outside, "15432") {
		t.Error("observing: a published port is closed")
	}
	for name, url := range map[string]string{
		"egress": "http://198.51.100.2:17000/", "between containers": "http://wfw-db:80/",
		"hairpin through the public address": "http://198.51.100.1:18081/",
	} {
		if !ctr(url) {
			t.Errorf("observing: container %s does not work", name)
		}
	}
	s := spec(1)
	ip := wardenv1.PathKind_PATH_KIND_IP
	s.Rules = []*wardenv1.FirewallRule{rule(ip, 18081, everyone...), rule(ip, 15432, admin+"/32")}
	applyConfirmed(t, m, s)

	check := func(when string) {
		t.Helper()
		if !get(outside, "18081") {
			t.Errorf("%s: allowed published port is closed", when)
		}
		if get(outside, "15432") {
			t.Errorf("%s: published database is open to others", when)
		}
		if !get(admin, "15432") {
			t.Errorf("%s: published database is closed to its source", when)
		}
	}
	check("applied")
	for name, url := range map[string]string{
		"egress": "http://198.51.100.2:17000/", "between containers": "http://wfw-db:80/",
		"hairpin through the public address": "http://198.51.100.1:18081/",
	} {
		if !ctr(url) {
			t.Errorf("container %s does not work", name)
		}
	}
	must("docker restart -t 1 wfw-db")
	eventually(t, "database back", 5*time.Second, func() bool { return get(admin, "15432") })
	check("after a container restart")

	// What a deploy does while no agent is running: a new network, a container,
	// and traffic out of it and into the host.
	deploy := func(name, when string) {
		t.Helper()
		must("docker network create " + name)
		must("docker run -d --name " + name + " --network " + name + " wl-busybox busybox httpd -f -p 80 -h /www")
		id, _ := sh("docker", "network", "inspect", "-f", "{{.Id}}", name)
		if set, _ := sh("nft", "list", "set", "inet", "warden", "trusted"); strings.Contains(set, "br-"+id[:12]) {
			t.Fatalf("%s: the new bridge is already in the set, so this proves nothing", when)
		}
		out, err := sh("docker", "exec", name, "busybox", "wget", "-q", "-T", "2", "-O", "/dev/null", "http://198.51.100.2:17000/")
		if err != nil {
			t.Errorf("%s: new container cannot reach the outside: %s", when, out)
		}
	}
	deploy("wfw-early", "no agent")
	reboot()
	boot(t, state)
	deploy("wfw-boot", "after warden-fw boot")
	// Boot knows nothing of ExtraTrusted; put the lab's own uplink back.
	if err := m.Reconcile(ctx(t)); err != nil {
		t.Fatal(err)
	}

	// A network created later is also added to the set once the agent runs.
	run, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(run) }()
	defer func() { stop(); <-done }()
	must("docker network create wfw-late")
	id, _ := sh("docker", "network", "inspect", "-f", "{{.Id}}", "wfw-late")
	bridgeName := "br-" + id[:12]
	eventually(t, "new bridge trusted", 5*time.Second, func() bool {
		out, _ := sh("nft", "list", "set", "inet", "warden", "trusted")
		return strings.Contains(out, bridgeName)
	})

	// The boot above emptied the traffic sets, so call both ports again.
	if !get(outside, "18081") || !get(admin, "15432") {
		t.Error("published ports closed")
	}
	obs, err := m.Observations(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	allowed := summary(obs, false)
	if allowed[outside+" 18081 PATH_KIND_IP"] == 0 || allowed[admin+" 15432 PATH_KIND_IP"] == 0 {
		t.Errorf("published ports are not observed by their original port: %v", allowed)
	}
}
