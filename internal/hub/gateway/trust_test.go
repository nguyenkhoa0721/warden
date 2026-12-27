package gateway_test

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/core"
	"warden/internal/hub/gateway"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/store"
)

// sources lists what of one server's addresses could open another's firewall.
func sources(t *testing.T, h *gatewaytest.Hub, id string) []string {
	t.Helper()
	fleet, _, err := h.Gateway.Fleet(ctx)
	must(t, err)
	var out []string
	for _, s := range fleet.Servers {
		if s.ID == id {
			for _, a := range slices.Concat(s.PublicIPs, s.PrivateIPs, s.EgressIPs) {
				out = append(out, a.String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func unconfirmed(t *testing.T, h *gatewaytest.Hub, id string) []string {
	t.Helper()
	servers, err := h.Store.Servers(ctx)
	must(t, err)
	trusted, err := h.Gateway.Trust(ctx, servers)
	must(t, err)
	return trusted[id].Unconfirmed
}

func iface(kind wardenv1.NetworkInterface_Kind, cidrs ...string) *wardenv1.NetworkInterface {
	return &wardenv1.NetworkInterface{Name: "x", Kind: kind, Cidrs: cidrs}
}

func connect1(t *testing.T, a *gatewaytest.Agent) {
	t.Helper()
	a.Disconnect()
	a.Connect()
	a.Sync()
}

func TestReportedAddressesOpenNothingUntilSeenOrConfirmed(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Remote = "" // the hub learns nothing from the connection
	a.Info().Interfaces = append(a.Info().Interfaces, iface(wardenv1.NetworkInterface_KIND_PRIVATE, "10.0.0.5/24"))
	connect1(t, a)
	if got := sources(t, h, a.ID); len(got) != 0 {
		t.Fatalf("trusted %v on the agent's word", got)
	}
	if got := unconfirmed(t, h, a.ID); !slices.Equal(got, []string{"10.0.0.5", a.Address}) {
		t.Fatalf("unconfirmed %v", got)
	}
	if err := h.Gateway.ConfirmAddresses(ctx, a.ID, []string{"192.0.2.200"}); err == nil {
		t.Fatal("confirmed an address the server does not report")
	}
	a.Remote = a.Address
	connect1(t, a)
	if got := sources(t, h, a.ID); !slices.Equal(got, []string{a.Address}) {
		t.Fatalf("seen: %v", got)
	}
	must(t, h.Gateway.ConfirmAddresses(ctx, a.ID, []string{"10.0.0.5"}))
	if got := sources(t, h, a.ID); !slices.Equal(got, []string{"10.0.0.5", a.Address}) {
		t.Fatalf("confirmed: %v", got)
	}
}

func TestAServerCannotTakeAnAddressThatIsSomeoneElses(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	must(t, h.Store.SetSetting(ctx, gateway.SettingAdminCIDRs, []byte(`["192.0.2.50/32"]`)))
	victim, attacker := h.Enroll(t, "victim", 1), h.Enroll(t, "attacker", 2)
	connect1(t, victim)
	attacker.Info().Interfaces = append(attacker.Info().Interfaces, iface(wardenv1.NetworkInterface_KIND_PUBLIC,
		victim.Address+"/32", "192.0.2.50/32", "198.51.100.1/32"))
	connect1(t, attacker)
	if got := sources(t, h, attacker.ID); !slices.Equal(got, []string{attacker.Address}) {
		t.Fatalf("attacker holds %v", got)
	}
	if got := unconfirmed(t, h, attacker.ID); len(got) != 0 {
		t.Fatalf("a refused address can still be confirmed: %v", got)
	}
	if err := h.Gateway.ConfirmAddresses(ctx, attacker.ID, []string{victim.Address}); err == nil {
		t.Fatal("confirmed another server's address")
	}
	incidents, err := h.Store.Incidents(ctx, store.IncidentFilter{ServerID: attacker.ID}, store.PageRequest{})
	must(t, err)
	if len(incidents.Items) != 3 || incidents.Items[0].Severity != "high" {
		t.Fatalf("incidents %+v", incidents.Items)
	}
	// Connecting from another's address is refused too.
	attacker.Remote = victim.Address
	connect1(t, attacker)
	if got := sources(t, h, attacker.ID); slices.Contains(got, victim.Address) {
		t.Fatalf("attacker holds %v", got)
	}
	if got := sources(t, h, victim.ID); !slices.Equal(got, []string{victim.Address}) {
		t.Fatalf("victim lost %v", got)
	}
}

func TestPrivateAddressesCollideWithinOneNetwork(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a, b := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2)
	for _, x := range []*gatewaytest.Agent{a, b} {
		x.Info().Interfaces = append(x.Info().Interfaces, iface(wardenv1.NetworkInterface_KIND_PRIVATE, "10.0.0.5/24"))
		connect1(t, x)
	}
	one, two := "vpc-1", "vpc-2"
	must(t, h.Store.UpdateServer(ctx, a.ID, store.ServerEdit{PrivateNetwork: &one}))
	must(t, h.Store.UpdateServer(ctx, b.ID, store.ServerEdit{PrivateNetwork: &two}))
	must(t, h.Gateway.ConfirmAddresses(ctx, a.ID, []string{"10.0.0.5"}))
	must(t, h.Gateway.ConfirmAddresses(ctx, b.ID, []string{"10.0.0.5"}))
	// Moved into one network, neither keeps it.
	must(t, h.Store.UpdateServer(ctx, b.ID, store.ServerEdit{PrivateNetwork: &one}))
	if slices.Contains(sources(t, h, a.ID), "10.0.0.5") || slices.Contains(sources(t, h, b.ID), "10.0.0.5") {
		t.Fatal("two servers of one network hold one address")
	}
}

func TestBehindAProxyTheRemoteAddressProvesNothing(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{BehindProxy: true})
	a := h.Enroll(t, "a", 1)
	connect1(t, a)
	if got := sources(t, h, a.ID); len(got) != 0 {
		t.Fatalf("trusted %v", got)
	}
}

func TestChangedKeysAreNotified(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	first := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
	other := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"
	a.Info().SshHostKeys = []string{first}
	connect1(t, a)
	a.Info().SshHostKeys = []string{other}
	a.Info().WireguardPublicKey = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
	connect1(t, a)
	keys, err := h.Gateway.HostKeys(ctx, a.ID)
	must(t, err)
	if len(keys) != 1 || keys[0].Type() != "ssh-ed25519" || len(h.Notifications("host_key_changed")) != 1 ||
		len(h.Notifications("wireguard_key_changed")) != 1 {
		t.Fatalf("keys %d, notified %d %d", len(keys), len(h.Notifications("host_key_changed")),
			len(h.Notifications("wireguard_key_changed")))
	}
}

func TestUnknownOutcomeAfterAReplayAnswer(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{ReplayGrace: time.Nanosecond})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	id, err := h.Gateway.Dispatch(ctx, "", a.ID, "x", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_CollectSnapshot{CollectSnapshot: &wardenv1.CollectSnapshot{}}
	})
	must(t, err)
	a.Result(a.Command(), wardenv1.CommandResult_STATUS_REJECTED, command.ErrReplayed.Error())
	a.Sync()
	stored, err := h.Store.Command(ctx, id)
	must(t, err)
	if stored.Status != store.CommandQueued {
		t.Fatalf("recorded %q before waiting for the real answer", stored.Status)
	}
	must(t, h.Gateway.Tick(ctx))
	stored, err = h.Store.Command(ctx, id)
	must(t, err)
	if stored.Status != store.CommandFailed || stored.Error != gateway.UnknownOutcome {
		t.Fatalf("%q %q", stored.Status, stored.Error)
	}
}

func miner(id, pid string) *wardenv1.Event {
	return &wardenv1.Event{Id: id, Kind: core.EventMinerIndicator, Severity: wardenv1.Severity_SEVERITY_CRITICAL,
		Subject: "/tmp/m", Attributes: map[string]string{core.AttrIndicator: "known_hash,pool_connection",
			core.AttrExecutable: "/tmp/m", core.AttrPID: pid, core.AttrStartTicks: "5"}}
}

func frozen(t *testing.T, h *gatewaytest.Hub, id string) int {
	t.Helper()
	queued, err := h.Store.QueuedCommands(ctx, id)
	must(t, err)
	n := 0
	for _, c := range queued {
		if c.Kind == "freeze_workload" {
			n++
		}
	}
	return n
}

func TestAutomaticFreezeIsOffByDefault(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	a.Events(miner("m1", "100"))
	if frozen(t, h, a.ID) != 0 {
		t.Fatal("froze without being allowed to")
	}
	must(t, h.Store.SetSetting(ctx, gateway.SettingAutoFreeze, []byte("true")))
	a.Events(miner("m2", "200"))
	if frozen(t, h, a.ID) != 1 {
		t.Fatal("not frozen although allowed")
	}
}

func TestIncidentsSurviveARestart(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	a.Events(miner("m1", "100"))
	a.Disconnect()
	h.Restart(t)
	a.Connect()
	a.Events(miner("m2", "200"))
	incidents, err := h.Store.Incidents(ctx, store.IncidentFilter{}, store.PageRequest{})
	must(t, err)
	if len(incidents.Items) != 1 {
		t.Fatalf("%d incidents", len(incidents.Items))
	}
}

func login(id, ip string, at time.Time, extra ...string) *wardenv1.Event {
	attrs := map[string]string{core.AttrUser: "deploy", core.AttrSourceIP: ip}
	if len(extra) == 2 {
		attrs[extra[0]] = extra[1]
	}
	return &wardenv1.Event{Id: id, Kind: core.EventLoginSucceeded, Subject: "deploy", Attributes: attrs,
		At: timestamppb.New(at), Severity: wardenv1.Severity_SEVERITY_INFO}
}

func titles(t *testing.T, h *gatewaytest.Hub) string {
	t.Helper()
	incidents, err := h.Store.Incidents(ctx, store.IncidentFilter{}, store.PageRequest{})
	must(t, err)
	var out []string
	for _, in := range incidents.Items {
		b, err := h.Store.Setting(context.Background(), "internal.incident."+in.ID)
		must(t, err)
		out = append(out, string(b))
	}
	return strings.Join(out, "\n")
}

func TestLoginLearning(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	morning := time.Now().UTC().Truncate(24 * time.Hour).Add(-24*time.Hour + 10*time.Hour)
	learned := func() bool {
		_, err := h.Store.Setting(ctx, "internal.known."+a.ID)
		return err == nil
	}
	// A stranger's login raises a finding and teaches nothing.
	a.Events(login("l1", "100.64.0.1", morning))
	if learned() || titles(t, h) == "" {
		t.Fatal("learned from a login that raised a finding")
	}
	src, _ := gateway.LoginSources(a.ID, map[string]string{core.AttrUser: "deploy", core.AttrSourceIP: "100.64.0.1"})
	must(t, h.Gateway.Vouch(ctx, src))
	// What a local user can write to auth.log teaches nothing either.
	for i := range 25 {
		a.Events(login("f"+netip.AddrFrom4([4]byte{0, 0, 0, byte(i)}).String(), "100.64.0.1", morning.Add(12*time.Hour), "log_source", "auth.log"))
	}
	for i := range 20 {
		a.Events(login("g"+netip.AddrFrom4([4]byte{0, 0, 0, byte(i)}).String(), "100.64.0.1", morning))
	}
	if strings.Contains(titles(t, h), "login.unusual_hour") {
		t.Fatal("usual hours were called unusual")
	}
	a.Events(login("l2", "100.64.0.2", morning.Add(12*time.Hour)))
	if !strings.Contains(titles(t, h), "login.unusual_hour") {
		t.Fatalf("an unusual hour went unnoticed: %s", titles(t, h))
	}
}

func TestRenewalGivesAWorkingCertificate(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	must(t, a.Renew(ctx))
	a.Connect()
	a.Sync()
	a.Disconnect()
	must(t, h.Store.RevokeCertificates(ctx, a.ID))
	if err := a.Renew(ctx); err == nil {
		t.Fatal("a revoked certificate was renewed")
	}
}

func TestPollPrimary(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{Standby: true})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	a.Sync()
	answered := make(chan int, 1)
	seen := make(chan bool, 1)
	go func() {
		enrolled, observations, err := h.Gateway.PollPrimary(ctx)
		if err != nil || len(observations) != 1 {
			enrolled = -1
		}
		seen <- len(observations) == 1 && observations[0].SeesPrimary
		answered <- enrolled
	}()
	id := a.Query()
	a.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_PeerHubStatus{PeerHubStatus: &wardenv1.PeerHubStatus{
		QueryId: id, PrimaryConnected: true}}})
	if connected, n := <-seen, <-answered; !connected || n != 1 {
		t.Fatalf("connected %t, enrolled %d", connected, n)
	}
}

func TestRepeatedResultsAreRecordedOnce(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	told := 0
	h.Gateway.OnResult(func(_ context.Context, operation, _ string) {
		if operation != "" {
			told++
		}
	})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	operation := store.NewID()
	_, err := h.Store.CreateOperation(ctx, store.Operation{ID: operation, Action: "test", Summary: "x"})
	must(t, err)
	id, err := h.Gateway.Dispatch(ctx, operation, a.ID, "x", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_CollectSnapshot{CollectSnapshot: &wardenv1.CollectSnapshot{}}
	})
	must(t, err)
	command := a.Command()
	for range 3 {
		a.Result(command, wardenv1.CommandResult_STATUS_SUCCEEDED, "")
	}
	a.Sync()
	stored, err := h.Store.Command(ctx, id)
	must(t, err)
	if stored.Status != store.CommandSucceeded || told != 1 {
		t.Fatalf("%q, told %d times", stored.Status, told)
	}
}

func TestALiftedBanIsNotBroughtBack(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	until := timestamppb.New(time.Now().Add(time.Hour))
	report := func(expires *timestamppb.Timestamp) {
		a.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Bans{Bans: &wardenv1.BanReport{Bans: []*wardenv1.Ban{
			{Cidr: "100.64.3.3/32", Origin: "crowdsec", ExpiresAt: expires}}}}})
		a.Sync()
	}
	count := func() int {
		bans, err := h.Store.ActiveBans(ctx)
		must(t, err)
		return len(bans)
	}
	report(until)
	bans, err := h.Store.ActiveBans(ctx)
	must(t, err)
	if len(bans) != 1 {
		t.Fatalf("%d bans", len(bans))
	}
	removed, err := h.Store.RemoveBan(ctx, bans[0].ID)
	must(t, err)
	must(t, h.Gateway.LiftBan(ctx, removed))
	report(until)
	if count() != 0 {
		t.Fatal("a repeated report undid the lift")
	}
	report(timestamppb.New(until.AsTime().Add(time.Hour)))
	if count() != 1 {
		t.Fatal("a new decision was ignored")
	}
}

func TestLoopbackPortsAreNotExposed(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	var reported []*wardenv1.ListeningPort
	for i, address := range []string{"127.0.0.1", "127.0.0.53", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "10.0.0.5", ""} {
		reported = append(reported, &wardenv1.ListeningPort{Port: uint32(1000 + i), Address: address})
	}
	a.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_State{State: &wardenv1.StateReport{ListeningPorts: reported}}})
	a.Sync()

	fleet, _, err := h.Gateway.Fleet(ctx)
	must(t, err)
	if got := fleet.Servers[0].ListeningPorts; !slices.Equal(got, []uint16{1004, 1005, 1006, 1007}) {
		t.Fatalf("ports offered to policy: %v", got)
	}
	b, _, err := h.Store.ServerState(ctx, a.ID, "ports")
	must(t, err)
	if !strings.Contains(string(b), "127.0.0.1") {
		t.Fatalf("the ports view lost the local socket: %s", b)
	}
}

func TestAServerIsNeverBannedButIsAccused(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	web, db, other := h.Enroll(t, "web", 1), h.Enroll(t, "db", 2), h.Enroll(t, "other", 3)
	for _, a := range []*gatewaytest.Agent{web, db, other} {
		a.Connect()
		a.Sync()
	}
	fleet, _, err := h.Gateway.Fleet(ctx)
	must(t, err)
	address := map[string]netip.Addr{}
	for _, s := range fleet.Servers {
		if len(s.PublicIPs) > 0 {
			address[s.ID] = s.PublicIPs[0]
		}
	}
	webIP := address[web.ID]
	if !webIP.IsValid() {
		t.Fatal("web has no address")
	}
	incidents := func() []store.Incident {
		page, err := h.Store.Incidents(ctx, store.IncidentFilter{}, store.PageRequest{})
		must(t, err)
		return page.Items
	}

	until := timestamppb.New(time.Now().Add(time.Hour))
	for range 2 { // a repeat, as after a reconnect
		db.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Bans{Bans: &wardenv1.BanReport{Bans: []*wardenv1.Ban{
			{Cidr: webIP.String(), Reason: "ssh-bf", Origin: "crowdsec", ExpiresAt: until}}}}})
		db.Sync()
	}
	bans, err := h.Store.ActiveBans(ctx)
	must(t, err)
	if len(bans) != 0 {
		t.Fatalf("a server was banned: %v", bans)
	}
	list := incidents()
	if len(list) != 1 || list[0].ServerID != web.ID || list[0].Severity != "critical" ||
		!strings.Contains(list[0].Title, "db") || !strings.Contains(list[0].Title, "web") ||
		len(list[0].SuggestedActions) != 1 || list[0].SuggestedActions[0].Action != "server.isolate" {
		t.Fatalf("incidents: %+v", list)
	}

	// Failed logins, which no ban stands in for on a private address.
	h.Gateway.CloseIncident(web.ID, list[0].ID)
	for i := range 5 {
		db.Events(&wardenv1.Event{Id: "f" + strconv.Itoa(i), Kind: core.EventLoginFailed, At: timestamppb.Now(),
			Attributes: map[string]string{core.AttrUser: "root", core.AttrMethod: "password",
				core.AttrSourceIP: webIP.String(), core.AttrPort: strconv.Itoa(4000 + i)}})
	}
	var accused bool
	for _, in := range incidents() {
		accused = accused || in.ServerID == web.ID && strings.Contains(in.Title, "failed login")
	}
	if !accused {
		t.Fatalf("no incident for the failed logins: %+v", incidents())
	}
}

func TestAPersonsUnfreezeOutranksTheDetectors(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a, b := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2)
	a.Connect()
	b.Connect()
	must(t, h.Store.SetSetting(ctx, gateway.SettingAutoFreeze, []byte("true")))
	must(t, h.Gateway.HoldAutoFreeze(ctx, a.ID))
	a.Events(miner("m1", "100"))
	b.Events(miner("m2", "100"))
	if frozen(t, h, a.ID) != 0 || frozen(t, h, b.ID) != 1 {
		t.Fatal("the hold is not on the unfrozen server alone")
	}
	a.Disconnect()
	b.Disconnect()
	h.Restart(t)
	a.Connect()
	a.Events(miner("m3", "300"))
	if frozen(t, h, a.ID) != 0 {
		t.Fatal("the hold did not survive a restart")
	}
}

func TestAPortInThePolicyIsNotNews(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	a.Connect()
	spec, err := proto.Marshal(&wardenv1.FirewallSpec{Revision: 1,
		Protected: &wardenv1.ProtectedAccess{SshPort: 2222}, WireguardPort: 51820,
		Rules: []*wardenv1.FirewallRule{{Protocol: wardenv1.Protocol_PROTOCOL_TCP,
			Ports: []*wardenv1.PortRange{{First: 80, Last: 80}}}}})
	must(t, err)
	must(t, h.Store.SetServerFirewall(ctx, store.ServerFirewall{ServerID: a.ID, Revision: 1, Spec: spec}))
	opened := func(subject string) {
		_, port, _ := strings.Cut(subject, "/")
		a.Events(&wardenv1.Event{Id: subject, Kind: core.EventPortOpened, Subject: subject,
			Attributes: map[string]string{core.AttrPort: port}})
	}
	count := func() int {
		page, err := h.Store.Incidents(ctx, store.IncidentFilter{}, store.PageRequest{})
		must(t, err)
		return len(page.Items)
	}
	for _, subject := range []string{"tcp/80", "tcp/2222", "udp/51820"} {
		opened(subject)
	}
	if count() != 0 {
		t.Fatal("a port the policy provides for raised an incident")
	}
	opened("udp/80")
	if count() != 1 {
		t.Fatal("a port outside the policy went unnoticed")
	}
}
