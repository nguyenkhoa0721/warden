package gateway_test

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/gateway"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/store"
)

var ctx = context.Background()

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func code(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if got := connect.CodeOf(err); err == nil || got != want {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func TestEnrollmentTokenIsSingleUse(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	server, err := h.Store.CreateServer(ctx, "a", nil)
	must(t, err)
	_, err = h.Store.CreateEnrollmentToken(ctx, server.ID, "single-use-enrollment-token")
	must(t, err)
	agent := h.NewAgent(t, "a", 1)
	response, err := agent.EnrollWith("single-use-enrollment-token")
	must(t, err)
	if response.GetServerId() != server.ID || len(response.GetHubs()) != 1 || len(response.GetTrust().GetKeys()) != 1 {
		t.Fatalf("response %v", response)
	}
	_, err = agent.EnrollWith("single-use-enrollment-token")
	code(t, err, connect.CodePermissionDenied)
	_, err = agent.EnrollWith("never issued")
	code(t, err, connect.CodePermissionDenied)
	// A source that keeps guessing is slowed down.
	for range 10 {
		if _, err = agent.EnrollWith("guess"); connect.CodeOf(err) == connect.CodeResourceExhausted {
			return
		}
	}
	t.Fatal("never rate limited")
}

func TestRevokedCertificateIsRefused(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	agent := h.Enroll(t, "a", 1)
	agent.Connect()
	agent.Sync()
	must(t, h.Store.RevokeCertificates(ctx, agent.ID))
	h.Gateway.Disconnect(agent.ID)
	agent.Closed()
	agent.Disconnect()
	if err := agent.Refused(); err == nil {
		t.Fatal("a revoked certificate connected")
	}
	if len(h.Gateway.Connected()) != 0 {
		t.Fatal("still counted as connected")
	}
}

func TestEventsAreStoredOnceAndRaiseOneIncident(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	agent := h.Enroll(t, "a", 1)
	agent.Connect()
	event := func() *wardenv1.Event {
		return &wardenv1.Event{Id: "trap-1", Kind: core.EventTrapTouched, Severity: wardenv1.Severity_SEVERITY_CRITICAL,
			Subject: "/root/.env", Attributes: map[string]string{core.AttrPath: "/root/.env", core.AttrTrapKind: "file"}}
	}
	for range 3 {
		if ids := agent.Events(event()); len(ids) != 1 || ids[0] != "trap-1" {
			t.Fatalf("acknowledged %v", ids)
		}
	}
	incidents, err := h.Store.Incidents(ctx, store.IncidentFilter{}, store.PageRequest{})
	must(t, err)
	if len(incidents.Items) != 1 || len(h.Notifications("incident")) != 1 {
		t.Fatalf("%d incidents, %d notifications", len(incidents.Items), len(h.Notifications("incident")))
	}
}

func report(origin string, ips ...string) *wardenv1.AgentMessage {
	r := &wardenv1.BanReport{}
	for _, ip := range ips {
		r.Bans = append(r.Bans, &wardenv1.Ban{Cidr: ip, Reason: "scan", Origin: origin,
			ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))})
	}
	return &wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Bans{Bans: r}}
}

func TestBansAreSharedButNeverProtectedAddresses(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	must(t, h.Store.SetSetting(ctx, gateway.SettingAdminCIDRs, []byte(`["192.0.2.50/32"]`)))
	a, b := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2)
	a.Connect()
	b.Connect()
	a.Sync()
	b.Sync()
	// An administrator, a peer server, the hub, a huge range and the loopback.
	a.Send(report("manual", "192.0.2.50", b.Address, "198.51.100.1", "10.0.0.0/8", "127.0.0.1", "nonsense", "192.0.2.99"))
	a.Sync()
	bans, err := h.Store.ActiveBans(ctx)
	must(t, err)
	if len(bans) != 1 || bans[0].CIDR != "192.0.2.99/32" || bans[0].Origin != "crowdsec" {
		t.Fatalf("bans %+v", bans)
	}
	for {
		sync := b.Until("sync_bans").GetSyncBans()
		if len(sync.GetAdd()) == 0 {
			continue
		}
		if sync.GetAdd()[0].GetCidr() != "192.0.2.99/32" {
			t.Fatalf("shared %v", sync)
		}
		return
	}
}

func TestBanStormPausesSharing(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a, b, c := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2), h.Enroll(t, "c", 3)
	a.Connect()
	b.Connect()
	c.Connect()
	a.Sync()
	for batch := range 3 {
		var ips []string
		for i := range 90 {
			ips = append(ips, netip.AddrFrom4([4]byte{100, 1, byte(batch), byte(i + 1)}).String())
		}
		a.Send(report("crowdsec", ips...))
	}
	a.Sync()
	paused, err := h.Gateway.BansPaused(ctx)
	must(t, err)
	bans, err := h.Store.ActiveBans(ctx)
	must(t, err)
	if len(bans) != 100 {
		t.Fatalf("%d bans stored from one server", len(bans))
	}
	if !paused.IsZero() {
		t.Fatal("one server paused sharing for everyone")
	}
	for n, other := range []*gatewaytest.Agent{b, c} {
		var ips []string
		for i := range 90 {
			ips = append(ips, netip.AddrFrom4([4]byte{100, 2, byte(n), byte(i + 1)}).String())
		}
		other.Send(report("crowdsec", ips...))
		other.Sync()
	}
	paused, err = h.Gateway.BansPaused(ctx)
	must(t, err)
	if paused.IsZero() || len(h.Notifications("bans_paused")) != 1 {
		t.Fatalf("paused %v, %d alerts", paused, len(h.Notifications("bans_paused")))
	}
	must(t, h.Gateway.ResumeBans(ctx))
	if paused, err = h.Gateway.BansPaused(ctx); err != nil || !paused.IsZero() {
		t.Fatal("still paused", err)
	}
}

func TestAServerCannotAnswerForAnother(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a, b := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2)
	id, err := h.Gateway.Dispatch(ctx, "", a.ID, "check", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_CollectSnapshot{CollectSnapshot: &wardenv1.CollectSnapshot{}}
	})
	must(t, err)
	b.Connect()
	b.Result(&wardenv1.Command{Id: id}, wardenv1.CommandResult_STATUS_SUCCEEDED, "")
	b.Sync()
	stored, err := h.Store.Command(ctx, id)
	must(t, err)
	if stored.Status != store.CommandQueued {
		t.Fatalf("status %q", stored.Status)
	}
	// It is delivered again until the server it is for answers.
	a.Connect()
	first := a.Until("collect_snapshot")
	a.Disconnect()
	a.Connect()
	if again := a.Signed(); again.GetKeyId() != "hub-key" {
		t.Fatalf("redelivery %v", again)
	}
	a.Succeed(first)
	a.Sync()
	if stored, err = h.Store.Command(ctx, id); err != nil || stored.Status != store.CommandSucceeded {
		t.Fatal(stored.Status, err)
	}
}

func TestCommandsThatNeedAPersonAreNotDispatched(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a := h.Enroll(t, "a", 1)
	_, err := h.Gateway.Dispatch(ctx, "", a.ID, "x", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RestartUnit{RestartUnit: &wardenv1.RestartUnit{Unit: "nginx.service"}}
	})
	if err == nil {
		t.Fatal("the hub key signed an approved command")
	}
}

func TestStandbySaysSoAndSendsNothing(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{Standby: true})
	a := h.Enroll(t, "a", 1)
	if !a.Connect().GetStandby() {
		t.Fatal("not announced as standby")
	}
	_, err := h.Gateway.Dispatch(ctx, "", a.ID, "x", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_CollectSnapshot{CollectSnapshot: &wardenv1.CollectSnapshot{}}
	})
	if err == nil {
		t.Fatal("a standby sent a command")
	}
}

func TestTunnelNeedsAnExpectationForThatServer(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	a, b := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2)
	pending, err := h.Gateway.ExpectTunnel(a.ID, "t1", time.Minute)
	must(t, err)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	wrong := b.Tunnel(ctx)
	must(t, wrong.Send(&wardenv1.TunnelFrame{TunnelId: "t1"}))
	_, err = wrong.Receive()
	code(t, err, connect.CodePermissionDenied)

	stream := a.Tunnel(ctx)
	must(t, stream.Send(&wardenv1.TunnelFrame{TunnelId: "t1"}))
	conn, err := pending.Wait(ctx)
	must(t, err)
	go conn.Write([]byte("from hub"))
	frame, err := stream.Receive()
	must(t, err)
	if string(frame.GetData()) != "from hub" {
		t.Fatalf("frame %q", frame.GetData())
	}
	must(t, stream.Send(&wardenv1.TunnelFrame{Data: []byte("from agent")}))
	got := make([]byte, len("from agent"))
	_, err = io.ReadFull(conn, got)
	must(t, err)
	if string(got) != "from agent" {
		t.Fatalf("read %q", got)
	}
	h.Gateway.CloseTunnels(a.ID)
	if _, err := conn.Read(got); err == nil {
		t.Fatal("still open")
	}
	must(t, stream.CloseRequest())
}
