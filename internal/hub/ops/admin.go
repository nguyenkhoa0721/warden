package ops

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"warden/internal/hub/alert"
	"warden/internal/hub/detect"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

const restoreTestTimeout = 15 * time.Minute

// Readiness returns the protection's own health.
func (s *Service) Readiness(ctx context.Context, a Actor) (Readiness, error) {
	out := Readiness{Items: []detect.Item{}}
	fleet, servers, err := s.wholeFleet(ctx, a, "get_security_posture")
	if err != nil {
		return out, err
	}
	add := func(id, level, title, detail, fix string) {
		out.Items = append(out.Items, detect.Item{ID: id, Level: level, Title: title, Detail: detail, Fix: fix})
	}
	var snapshot detect.Snapshot
	groups, err := s.store.Groups(ctx)
	if err != nil {
		return out, err
	}
	byID := map[string]store.Server{}
	for _, v := range servers {
		byID[v.ID] = v
		if v.IsController {
			snapshot.Controller = &detect.Controller{Alive: v.Status == store.ServerOnline}
		}
	}
	for _, g := range groups {
		group := detect.AppGroup{ID: g.ID, Name: g.Name}
		for _, id := range g.ServerIDs {
			group.Servers = append(group.Servers, detect.Node{ServerID: id, Online: byID[id].Status == store.ServerOnline})
		}
		snapshot.Groups = append(snapshot.Groups, group)
	}
	probes, err := s.store.Probes(ctx)
	if err != nil {
		return out, err
	}
	for _, p := range probes {
		if !p.Last.CertExpiresAt.IsZero() {
			snapshot.Certificates = append(snapshot.Certificates, detect.Certificate{Domain: p.Name, ExpiresAt: p.Last.CertExpiresAt})
		}
	}
	out.Items = append(out.Items, detect.Readiness(snapshot, s.now())...)
	if len(fleet.Admins) == 0 {
		add("admin-ips", "warning", "No admin addresses set", "Isolation will not keep SSH open.", "Add admin addresses in the settings.")
	}
	channels, err := s.alertChannels(ctx)
	if err != nil {
		return out, err
	}
	switch channels {
	case 0:
		add("no-alert-channel", "danger", "No alert channel set",
			"During an incident, only the person with this page open will know.", "Add Telegram, Slack, a webhook or email in the settings.")
	case 1:
		add("one-alert-channel", "warning", "Only one alert channel set",
			"If that channel breaks, serious alerts will not reach you.", "Add one more channel in the settings.")
	}
	var observing []string
	for _, v := range servers {
		if v.Status != store.ServerPending && v.FirewallMode != "enforce" {
			observing = append(observing, v.Name)
		}
	}
	if len(observing) > 0 {
		add("observe-mode", "warning", "A server is in observe mode",
			strings.Join(observing, ", ")+" blocks nothing, including banned IPs.", "Switch it to enforce once you have reviewed the preview.")
	}
	states, err := s.store.ServerFirewalls(ctx)
	if err != nil {
		return out, err
	}
	outdated := outdatedServerLists(fleet, states)
	var stale []string
	for _, v := range servers {
		if v.Status != store.ServerPending && outdated[v.ID] {
			stale = append(stale, v.Name)
		}
	}
	if len(stale) > 0 {
		add("server-list-outdated", "warning", "The never-banned server list is outdated",
			strings.Join(stale, ", ")+" may block a newly added server or one with a changed IP by mistake.", "Apply the firewall again.")
	}
	oldAdmins := outdatedAdminLists(fleet, states)
	stale = nil
	for _, v := range servers {
		if v.Status != store.ServerPending && oldAdmins[v.ID] {
			stale = append(stale, v.Name)
		}
	}
	if len(stale) > 0 {
		add("admin-list-outdated", "warning", "New admin addresses have not reached the firewall",
			strings.Join(stale, ", ")+" still allow SSH from the old list.", "Apply the firewall again.")
	}
	can, cannot, err := s.notFollowing(ctx, servers)
	if err != nil {
		return out, err
	}
	names := func(list []store.Server) string {
		var out []string
		for _, v := range list {
			out = append(out, v.Name)
		}
		return strings.Join(out, ", ")
	}
	if len(can) > 0 {
		add("not-following", "danger", "Some servers do not follow this hub",
			names(can)+" ignore every command from this hub.", "Approve the action for the servers that should follow this hub.")
	}
	if len(cannot) > 0 {
		add("cannot-follow", "danger", "Some servers cannot follow this hub",
			names(cannot)+" have never been told to trust this hub (trust_standby).", "Reinstall the agent with a new enrollment command.")
	}
	if err := s.hubReadiness(ctx, add); err != nil {
		return out, err
	}
	if err := s.pairReadiness(ctx, add); err != nil {
		return out, err
	}
	out.Hub.ReplicationConfigured, out.Hub.PeerConfigured = s.cfg.ReplicationConfigured, s.cfg.Peer != nil
	if paused, err := s.gw.BansPaused(ctx); err != nil {
		return out, err
	} else if !paused.IsZero() {
		add("bans-paused", "danger", "Automatic ban sharing is paused", "More than 200 new IPs in 5 minutes.", "Review the ban list, then let it run again.")
	}
	if s.cfg.Replication != nil {
		lag, seen := s.cfg.Replication.Health()
		if lag != nil {
			seconds := lag.Seconds()
			out.Hub.ReplicationLagSeconds = &seconds
		}
		out.Hub.StandbySeenAt = timePtr(seen)
	}
	if s.cfg.RestoreTest != nil {
		out.Hub.LastRestoreTestAt = timePtr(s.cfg.RestoreTest.LastSuccess())
	}
	return out, nil
}

// alertChannels counts the channels whose required settings are all present.
// Whether one works is known only by sending through it.
func (s *Service) alertChannels(ctx context.Context) (int, error) {
	list, err := s.store.Settings(ctx)
	if err != nil {
		return 0, err
	}
	set := map[string]bool{}
	for _, x := range list {
		set[x.Key] = x.Secret || settingValue(x.Value) != ""
	}
	n := 0
	for _, keys := range [][]string{
		{"alerts.telegram_bot_token", "alerts.telegram_chat_id"},
		{"alerts.slack_webhook_url"},
		{"alerts.webhook_url"},
		{"alerts.smtp_host", "alerts.email_to"},
	} {
		if !slices.ContainsFunc(keys, func(k string) bool { return !set[k] }) {
			n++
		}
	}
	return n, nil
}

// SettingKeyProbe is a secret the primary seals once, to show whether the hub
// reading the database holds its key.
const SettingKeyProbe = "internal.key_probe"

// pairReadiness reports what would make a takeover fail its owner.
func (s *Service) pairReadiness(ctx context.Context, add func(id, level, title, detail, fix string)) error {
	_, standby, err := s.gw.Leadership(ctx)
	if err != nil {
		return err
	}
	if standby {
		registry, err := s.cfg.Signer.Passkeys(ctx)
		if err != nil {
			return unavailable("The warden-signer does not respond")
		}
		if !slices.ContainsFunc(registry.Passkeys, func(k signer.Passkey) bool { return k.Role == signer.RoleOwner }) {
			add("standby-owner", "danger", "Standby hub has no owner passkey",
				"No one can approve a takeover.", "Register the owner passkey on the standby hub.")
		}
	}
	if s.cfg.Peer == nil {
		return nil
	}
	// A standby's peer is the primary, which the servers were not asked about.
	if !standby {
		untrusting, err := s.untrusting(ctx)
		if err != nil {
			return err
		}
		if len(untrusting) > 0 {
			var names []string
			for _, v := range untrusting[:min(len(untrusting), 20)] {
				names = append(names, v.Name)
			}
			if more := len(untrusting) - len(names); more > 0 {
				names = append(names, "and "+strconv.Itoa(more)+" other servers")
			}
			add("standby-untrusted", "danger", "Some servers do not trust the standby hub",
				strings.Join(names, ", ")+" will not connect to the standby hub when it takes over.",
				"Approve the action to trust the standby hub.")
		}
	}
	if _, err := s.store.Secret(ctx, SettingKeyProbe); err != nil && !errors.Is(err, store.ErrNotFound) {
		add("peer-master-key", "danger", "The other hub's encryption key is missing",
			"This hub cannot open the secrets the other hub has stored.", "Copy the other hub's key into the peer-master-key credential.")
	}
	return nil
}

// RunRestoreTest starts a backup restore test and returns the operation.
func (s *Service) RunRestoreTest(ctx context.Context, a Actor) (string, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return "", err
	}
	if s.cfg.RestoreTest == nil {
		return "", unavailable("Backup is not configured")
	}
	running, err := s.store.Operations(ctx, []string{store.OpRunning}, store.PageRequest{Limit: store.MaxLimit})
	if err != nil {
		return "", lookup(err)
	}
	if slices.ContainsFunc(running.Items, func(o store.Operation) bool { return o.Action == "restore.test" }) {
		return "", conflict("A restore is already running")
	}
	op, err := s.store.CreateOperation(ctx, store.Operation{ID: store.NewID(), Action: "restore.test",
		Summary: "Test restore of a backup", Actor: a.label(), Status: store.OpRunning})
	if err != nil {
		return "", lookup(err)
	}
	if err := s.audit(ctx, a, "restore.test", op.ID, ""); err != nil {
		return "", err
	}
	background := context.WithoutCancel(ctx)
	s.work.Go(func() {
		ctx, cancel := context.WithTimeout(background, restoreTestTimeout)
		defer cancel()
		status := store.OpSucceeded
		if err := s.cfg.RestoreTest.Once(ctx); err != nil {
			s.log.Error("restore test", "error", err)
			status = store.OpFailed
		}
		if err := s.store.SetOperationStatus(background, op.ID, status, time.Time{}); err != nil {
			s.log.Error("store operation status", "error", err)
		}
		s.changed("operation", op.ID)
	})
	return op.ID, nil
}

func probeView(p store.Probe) Probe {
	return Probe{ID: p.ID, Name: p.Name, Kind: p.Kind, Address: p.Address, LastStatus: p.LastStatus,
		LastError: p.Last.Error, LatencyMS: p.Last.Latency.Milliseconds(),
		CertExpiresAt: timePtr(p.Last.CertExpiresAt), CheckedAt: timePtr(p.Last.At)}
}

// Probes lists the checks run from the hub.
func (s *Service) Probes(ctx context.Context, a Actor) ([]Probe, error) {
	if err := person(a, store.RoleViewer); err != nil {
		return nil, err
	}
	list, err := s.store.Probes(ctx)
	if err != nil {
		return nil, err
	}
	out := []Probe{}
	for _, p := range list {
		out = append(out, probeView(p))
	}
	return out, nil
}

// AddProbe adds a check.
func (s *Service) AddProbe(ctx context.Context, a Actor, name, kind, address string) (Probe, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return Probe{}, err
	}
	if s.cfg.Probes == nil {
		return Probe{}, unavailable("Probing from the hub is not enabled")
	}
	if name == "" || name != clean(name, 64) || len(address) > 500 || address != clean(address, 500) {
		return Probe{}, ErrInvalid
	}
	if err := s.cfg.Probes.Allowed(kind, address); err != nil {
		return Probe{}, invalid("Probe address is not allowed")
	}
	p, err := s.store.CreateProbe(ctx, store.Probe{Name: name, Kind: kind, Address: address})
	if err != nil {
		return Probe{}, lookup(err)
	}
	return probeView(p), s.audit(ctx, a, "probe.add", p.ID, name+" "+kind)
}

// DeleteProbe removes a check.
func (s *Service) DeleteProbe(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if err := s.store.DeleteProbe(ctx, id); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "probe.delete", id, "")
}

// Defence returns the under-attack state.
func (s *Service) Defence(_ context.Context, a Actor) (DefenceState, error) {
	if err := person(a, store.RoleViewer); err != nil {
		return DefenceState{}, err
	}
	if s.cfg.Defence == nil {
		return DefenceState{}, unavailable("Cloudflare is not configured")
	}
	return s.cfg.Defence.State(), nil
}

// SetDefence switches under-attack mode on for a while, or off.
func (s *Service) SetDefence(ctx context.Context, a Actor, enabled bool, minutes int) (DefenceState, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return DefenceState{}, err
	}
	if s.cfg.Defence == nil {
		return DefenceState{}, unavailable("Cloudflare is not configured")
	}
	if enabled && (minutes < 1 || minutes > 7*24*60) {
		return DefenceState{}, ErrInvalid
	}
	if err := s.audit(ctx, a, "defence.set", "cloudflare", fmt.Sprintf("enabled=%t minutes=%d", enabled, minutes)); err != nil {
		return DefenceState{}, err
	}
	if err := s.cfg.Defence.Set(ctx, enabled, time.Duration(minutes)*time.Minute); err != nil {
		s.log.Warn("set defence", "error", err)
		return DefenceState{}, unavailable("Cloudflare could not complete the request")
	}
	return s.cfg.Defence.State(), nil
}

func channelView(c alert.ChannelStatus) AlertStatus {
	return AlertStatus{Channel: c.Name, OK: !c.TestFailed && !c.LastErrorAt.After(c.LastSuccess),
		LastSentAt: timePtr(c.LastSuccess), LastError: c.LastError, LastTestAt: timePtr(c.LastTest)}
}

// AlertStatus returns the health of the alert channels.
func (s *Service) AlertStatus(_ context.Context, a Actor) ([]AlertStatus, error) {
	if err := person(a, store.RoleViewer); err != nil {
		return nil, err
	}
	if s.cfg.Alerts == nil {
		return []AlertStatus{}, nil
	}
	out := []AlertStatus{}
	for _, c := range s.cfg.Alerts.Status() {
		out = append(out, channelView(c))
	}
	return out, nil
}

// TestAlerts sends a test message on every channel.
func (s *Service) TestAlerts(ctx context.Context, a Actor) ([]AlertStatus, error) {
	if err := s.change(ctx, a, store.RoleOwner); err != nil {
		return nil, err
	}
	if s.cfg.Alerts == nil {
		return nil, unavailable("No alert channel is configured")
	}
	if err := s.audit(ctx, a, "alerts.test", "", ""); err != nil {
		return nil, err
	}
	s.cfg.Alerts.Test(ctx)
	return s.AlertStatus(ctx, a)
}

// AuditLog lists the audit log, newest first.
func (s *Service) AuditLog(ctx context.Context, a Actor, p store.PageRequest) (List[AuditEntry], error) {
	out := List[AuditEntry]{Items: []AuditEntry{}}
	if err := person(a, store.RoleOwner); err != nil {
		return out, err
	}
	page, err := s.store.AuditLog(ctx, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, e := range page.Items {
		out.Items = append(out.Items, AuditEntry{ID: strconv.FormatInt(e.Seq, 10), At: e.At, Actor: e.Actor,
			Action: e.Action, Target: e.Target, Detail: e.Detail})
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// User is one person with access.
type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// Users lists who has access. Changes go through an approval.
func (s *Service) Users(ctx context.Context, a Actor) ([]User, error) {
	if err := person(a, store.RoleOwner); err != nil {
		return nil, err
	}
	list, err := s.store.Users(ctx)
	if err != nil {
		return nil, err
	}
	out := []User{}
	for _, u := range list {
		// Without a passkey the row only keeps a name for the history.
		keys, err := s.store.Passkeys(ctx, u.ID)
		if err != nil {
			return nil, lookup(err)
		}
		if len(keys) > 0 {
			out = append(out, User{u.ID, u.Name, u.Role})
		}
	}
	return out, nil
}
