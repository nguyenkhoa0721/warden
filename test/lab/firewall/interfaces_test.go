//go:build lab

package firewalllab

import (
	"context"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// plug joins a new bridge to the outside world's namespace through a veth, so
// that connections from there arrive on the bridge. It returns the far address
// and the near one.
func plug(t *testing.T, bridgeName string, subnet string) (far, near string) {
	t.Helper()
	port, peer := "p"+subnet, "q"+subnet
	near, far = "10.77."+subnet+".1", "10.77."+subnet+".2"
	must("ip link add " + bridgeName + " type bridge")
	must("ip addr add " + near + "/24 dev " + bridgeName)
	must("ip link set " + bridgeName + " up")
	must("ip link add " + port + " type veth peer name " + peer + " netns " + extNS)
	must("ip link set " + port + " master " + bridgeName)
	must("ip link set " + port + " up")
	must("ip -n " + extNS + " addr add " + far + "/24 dev " + peer)
	must("ip -n " + extNS + " link set " + peer + " up")
	t.Cleanup(func() {
		_, _ = sh("ip", "link", "del", bridgeName)
		_, _ = sh("ip", "link", "del", port)
	})
	eventually(t, bridgeName+" forwards", 5*time.Second, func() bool {
		_, err := sh("ip", "netns", "exec", extNS, "ping", "-c1", "-W1", near)
		return err == nil
	})
	return far, near
}

func TestBridgesAndUplinks(t *testing.T) {
	m, dir := manager(t)
	servers(t)
	// Two bridges carry default routes: one named like a hypervisor's, one
	// exactly as Docker would name its own.
	exFar, exNear := plug(t, "br-ex", "1")
	likeFar, likeNear := plug(t, "br-eeeeeeeeeeee", "2")
	must("ip route add default via " + exFar + " dev br-ex metric 500")
	must("ip -6 route add default dev br-eeeeeeeeeeee metric 500")
	applyConfirmed(t, m, spec(1))

	// Everything below appears after the ruleset, with no agent running.
	newFar, newNear := plug(t, "br-cccccccccccc", "3")
	ownFar, ownNear := plug(t, "mynet0", "4")
	lanFar, lanNear := plug(t, "br-lan", "5")

	// Named like Docker's but not a bridge.
	must("ip link add br-dddddddddddd type veth peer name qveth netns " + extNS)
	t.Cleanup(func() { _, _ = sh("ip", "link", "del", "br-dddddddddddd") })
	must("ip addr add 10.77.6.1/24 dev br-dddddddddddd")
	must("ip link set br-dddddddddddd up")
	must("ip -n " + extNS + " addr add 10.77.6.2/24 dev qveth")
	must("ip -n " + extNS + " link set qveth up")

	reach := func(when string, far, near string, want bool) {
		t.Helper()
		if got := open(extNS, far, near+":9000"); got != want {
			t.Errorf("%s: from %s: open=%v, want %v", when, far, got, want)
		}
	}
	check := func(when string, custom bool) {
		t.Helper()
		reach(when+", new docker bridge", newFar, newNear, true)
		reach(when+", uplink br-ex", exFar, exNear, false)
		reach(when+", uplink named like docker's", likeFar, likeNear, false)
		reach(when+", bridge that is not docker's", lanFar, lanNear, false)
		reach(when+", custom name", ownFar, ownNear, custom)
		reach(when+", veth with a bridge's name", "10.77.6.2", "10.77.6.1", false)
	}
	check("applied", false)

	rejected, err := m.TrustBridges(ctx(t), []string{"mynet0", "br-ex", "br-eeeeeeeeeeee", "wan0", "nothere"})
	if err != nil || len(rejected) != 4 {
		t.Fatalf("rejected %v, %v", rejected, err)
	}
	check("custom name given", true)
	reboot()
	boot(t, dir)
	check("after boot", true)

	// The agent follows default routes, and one that disappears is remembered.
	run, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(run) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	set := func(name string) string {
		out, _ := sh("nft", "list", "set", "inet", "warden", name)
		return out
	}
	must("ip route add default via " + newFar + " dev br-cccccccccccc metric 600")
	eventually(t, "new uplink noticed", 5*time.Second, func() bool {
		return strings.Contains(set("uplink"), "br-cccccccccccc") && !strings.Contains(set("trusted"), "br-cccccccccccc")
	})
	reach("became an uplink", newFar, newNear, false)
	must("ip route del default dev br-ex")
	time.Sleep(time.Second)
	reach("default route gone for a moment", exFar, exNear, false)

	// Observe mode drops nothing, and says so about bans.
	observing := spec(2)
	observing.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	applyConfirmed(t, m, observing)
	res, err := m.SyncBans(ctx(t), ban(time.Hour, "198.51.100.77"))
	st, serr := m.Status(ctx(t))
	if err != nil || serr != nil || res.Enforced || st.BansEnforced {
		t.Errorf("observe: %+v %+v %v %v", res, st, err, serr)
	}
}
