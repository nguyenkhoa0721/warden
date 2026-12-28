package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/adapter/cloudflare"
	"warden/internal/hub/adapter/coolify"
	"warden/internal/hub/adapter/probe"
	"warden/internal/hub/alert"
	"warden/internal/hub/gateway"
	"warden/internal/hub/ha"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

const (
	auditHeadEvery    = 24 * time.Hour
	rangesEvery       = 24 * time.Hour
	restoreSettingKey = "internal.restore_test_at"
	beaconKey         = "internal.replication_beacon"
)

// integrations connects one node to everything outside the hub. It is the
// gateway's notifier and ops' probes and defence.
type integrations struct {
	n          *node
	dispatcher *alert.Dispatcher
	ranges     *cloudflare.Keeper
	attack     *cloudflare.UnderAttack
	receiver   *coolify.Receiver
	deploys    *coolify.Receiver // the same webhook for any other tool
	enricher   *coolify.Enricher
	prober     *probe.Prober
	lag        *ha.LagMonitor
	restoreRun *ha.RestoreTest

	// set only when there is a replica, so that ops sees nil otherwise
	replication ops.Replication
	restore     ops.RestoreTest

	mu            sync.Mutex
	lastAuditHead time.Time
}

func criticalAlert(key, title, body string) alert.Alert {
	return alert.Alert{Severity: alert.Critical, Key: key, Title: title, Body: body}
}

func (n *node) alert(v alert.Alert) {
	if err := n.integrations.dispatcher.Notify(v); err != nil {
		n.app.log.Warn("queue alert", "error", err)
	}
}

// Notify implements gateway.Notifier.
func (in *integrations) Notify(_ context.Context, v gateway.Notification) {
	// The audit chain's head goes out once a day, not every hour.
	if v.Kind == "audit_head" {
		in.mu.Lock()
		now := in.n.app.cfg.Now()
		early := now.Sub(in.lastAuditHead) < auditHeadEvery
		if !early {
			in.lastAuditHead = now
		}
		in.mu.Unlock()
		if early {
			return
		}
	}
	a := alert.Alert{Severity: alert.Critical, Key: v.Kind + " " + v.ServerID + " " + v.IncidentID + " " + v.Subject,
		Title: v.Title}
	switch v.Severity {
	case wardenv1.Severity_SEVERITY_INFO:
		a.Severity = alert.Info
	case wardenv1.Severity_SEVERITY_LOW, wardenv1.Severity_SEVERITY_HIGH:
		a.Severity = alert.Warning
	}
	if v.IncidentID != "" {
		a.Path = "/incidents/" + url.PathEscape(v.IncidentID)
	}
	in.n.alert(a)
}

// value reads a setting, secret or not; empty when there is none.
func (in *integrations) value(ctx context.Context, key string) string {
	v, err := in.n.store.Setting(ctx, key)
	if err != nil {
		v, err = in.n.store.Secret(ctx, key)
	}
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			in.n.app.log.Warn("read setting", "key", key, "error", err)
		}
		return ""
	}
	return string(v)
}

func (in *integrations) prefixes(ctx context.Context, key string) []netip.Prefix {
	var list []string
	if json.Unmarshal([]byte(in.value(ctx, key)), &list) != nil {
		return nil
	}
	var out []netip.Prefix
	for _, s := range list {
		if p, err := gateway.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// prepare builds the parts. The database may be a standby's read-only copy.
func (in *integrations) prepare() error {
	n := in.n
	a := n.app
	cfg := &a.cfg
	ctx := n.ctx

	options := alert.Options{HubOrigin: cfg.PublicURL, Logger: logger(a.log, "alert")}
	if !n.standby {
		options.Store = n.store
		channels, err := n.store.AlertChannels(ctx)
		if err != nil {
			return fmt.Errorf("read alert channels: %w", err)
		}
		for _, c := range channels {
			if c.LastTestAt.After(options.LastTest) {
				options.LastTest = c.LastTestAt
			}
		}
		options.OnTest = func(at time.Time, results []alert.Result) {
			for _, r := range results {
				c := store.AlertChannel{Channel: r.Channel, LastTestAt: at, TestFailed: r.Err != nil}
				if err := n.store.SaveAlertChannel(n.ctx, c); err != nil && n.ctx.Err() == nil {
					a.log.Warn("record alert test", "error", err)
				}
			}
		}
	}
	options.Routes, options.Quiet = in.alertSettings(ctx)
	var err error
	if in.dispatcher, err = alert.New(options); err != nil {
		return fmt.Errorf("alerts: %w", err)
	}

	ranges := cloudflare.NewClient(cloudflare.Config{})
	if in.ranges, err = cloudflare.NewKeeper(ranges, filepath.Join(cfg.StateDir, "cloudflare-ranges.json"), cfg.Now); err != nil {
		return err
	}
	if in.attack, err = cloudflare.NewUnderAttack(zones{in}, filepath.Join(cfg.StateDir, "under-attack.json"), cfg.Now,
		logger(a.log, "cloudflare")); err != nil {
		return fmt.Errorf("under attack mode: %w", err)
	}
	probing := cfg.Probes
	probing.Now = cfg.Now
	in.prober = probe.New(probing)

	if cfg.Replica != nil {
		last, _ := time.Parse(time.RFC3339, in.value(ctx, restoreSettingKey))
		in.restoreRun, err = ha.NewRestoreTest(ha.RestoreTestOptions{Dir: filepath.Join(cfg.StateDir, "restore-test"),
			Source: cfg.Replica, Verify: verifyCopy, LastSuccess: last, Now: cfg.Now,
			OnResult: func(r ha.RestoreResult) {
				if r.Error != "" {
					n.alert(criticalAlert("restore_test", "Backup restore test failed", r.Error))
				} else if !n.standby {
					if err := n.store.SetSetting(n.ctx, restoreSettingKey, []byte(r.LastSuccess.UTC().Format(time.RFC3339))); err != nil && n.ctx.Err() == nil {
						a.log.Warn("record restore test", "error", err)
					}
				}
			}})
		if err != nil {
			return fmt.Errorf("restore test: %w", err)
		}
		in.restore = restoreTest{in.restoreRun}
		if !n.standby {
			in.lag = ha.NewLagMonitor(ha.LagOptions{Replica: cfg.Replica, Now: cfg.Now, Logger: a.log,
				Beacon: func(ctx context.Context) error {
					return n.store.SetSetting(ctx, beaconKey, []byte(cfg.Now().UTC().Format(time.RFC3339)))
				},
				OnChange: func(r ha.Replication) {
					if r.Behind {
						n.alert(criticalAlert("replication", "Hub data replication is lagging",
							"The standby hub and the backup do not have the latest data."))
					}
				}})
			in.replication = replication{in}
		}
	}

	if cfg.WebhookSecret != "" && !n.standby {
		if in.enricher, err = coolify.NewEnricher(coolify.EnricherOptions{Reader: deployments{in}, Completer: n.store,
			Logger: logger(a.log, "coolify")}); err != nil {
			return err
		}
		in.receiver, err = coolify.NewReceiver(coolify.ReceiverConfig{Secret: cfg.WebhookSecret, Allowed: in.fromController,
			Sink: in.change, Now: cfg.Now, Logger: logger(a.log, "coolify")})
		if err != nil {
			return fmt.Errorf("coolify webhook: %w", err)
		}
		if in.deploys, err = coolify.NewReceiver(coolify.ReceiverConfig{Secret: cfg.WebhookSecret, Plain: true,
			Allowed: in.fromController, Sink: in.deployed, Now: cfg.Now, Logger: logger(a.log, "deploys")}); err != nil {
			return fmt.Errorf("deploy webhook: %w", err)
		}
	}
	return nil
}

// start runs a primary's integrations.
func (in *integrations) start() {
	n := in.n
	cfg := &n.app.cfg
	n.run(in.watchDisk)
	n.run(func(ctx context.Context) { in.prober.Run(ctx, in.targets, in.probed) })
	n.run(func(ctx context.Context) { in.attack.Run(ctx, time.Minute) })
	if in.lag != nil {
		n.run(in.watchReplication)
	}
	if in.restoreRun != nil {
		n.run(in.restoreRun.Run)
	}
	if in.enricher != nil {
		n.run(in.enricher.Run)
	}
	if cfg.Outbound {
		n.run(func(ctx context.Context) {
			in.refreshRanges(ctx)
			every(ctx, rangesEvery, func() { in.refreshRanges(ctx) })
		})
	}
}

// refreshRanges stores Cloudflare's addresses, which the firewall trusts. A
// bad or missing answer keeps the last good list.
func (in *integrations) refreshRanges(ctx context.Context) {
	if err := in.ranges.Refresh(ctx); err != nil && ctx.Err() == nil {
		in.n.app.log.Warn("refresh Cloudflare ranges", "error", err)
	}
	r, ok := in.ranges.Current()
	if !ok {
		return
	}
	var list []string
	for _, p := range slices.Concat(r.IPv4, r.IPv6) {
		list = append(list, p.String())
	}
	encoded, err := json.Marshal(list)
	if err == nil {
		err = in.n.store.SetSetting(ctx, gateway.SettingCloudflareCIDRs, encoded)
	}
	if err != nil && ctx.Err() == nil {
		in.n.app.log.Warn("store Cloudflare ranges", "error", err)
	}
}

// reload applies stored settings. Only alerts are cached; the rest is read
// when used.
func (in *integrations) reload(ctx context.Context) {
	in.dispatcher.Reconfigure(in.alertSettings(ctx))
}

// alertSettings builds the channels from what is stored. A channel that is
// half filled in is left out and logged.
func (in *integrations) alertSettings(ctx context.Context) ([]alert.Route, alert.QuietHours) {
	get := func(key string) string { return in.value(ctx, "alerts."+key) }
	var routes []alert.Route
	add := func(name string, c alert.Channel, err error) {
		if err != nil {
			in.n.app.log.Warn("alert channel not set up", "channel", name, "error", err)
			return
		}
		routes = append(routes, alert.Route{Channel: c, MinSeverity: minSeverity(get(name + "_min_severity"))})
	}
	if token, chat := get("telegram_bot_token"), get("telegram_chat_id"); token != "" && chat != "" {
		c, err := alert.NewTelegram(alert.TelegramConfig{HTTP: in.n.app.cfg.AlertHTTP, Token: token, ChatID: chat})
		add("telegram", c, err)
	}
	if u := get("slack_webhook_url"); u != "" {
		c, err := alert.NewSlack(alert.SlackConfig{HTTP: in.n.app.cfg.AlertHTTP, WebhookURL: u})
		add("slack", c, err)
	}
	if u := get("webhook_url"); u != "" {
		c, err := alert.NewWebhook(alert.WebhookConfig{HTTP: in.n.app.cfg.AlertHTTP, URL: u, Secret: []byte(get("webhook_secret"))})
		add("webhook", c, err)
	}
	if host, to := get("smtp_host"), get("email_to"); host != "" && to != "" {
		port, _ := strconv.Atoi(get("smtp_port"))
		user := get("smtp_username")
		from := user
		if !strings.Contains(from, "@") {
			from = "warden@" + in.n.app.cfg.RPID
		}
		c, err := alert.NewEmail(alert.SMTPConfig{Host: host, Port: port, ImplicitTLS: port == 465, Username: user,
			Password: get("smtp_password"), From: from,
			To: strings.FieldsFunc(to, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })})
		add("email", c, err)
	}
	clock := func(v string) time.Duration {
		t, err := time.Parse("15:04", v)
		if err != nil {
			return 0
		}
		return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
	}
	return routes, alert.QuietHours{Start: clock(get("quiet_start")), End: clock(get("quiet_end"))}
}

// minSeverity reads a channel's level; anything unknown lets everything
// through, as an alert too many is better than one too few.
func minSeverity(v string) alert.Severity {
	switch v {
	case "warning":
		return alert.Warning
	case "critical":
		return alert.Critical
	}
	return alert.Info
}

// Allowed implements ops.Probes: refuse what the prober would never dial. A
// name is checked again when it is resolved.
func (in *integrations) Allowed(kind, address string) error {
	host := ""
	switch probe.Kind(kind) {
	case probe.HTTP:
		u, err := url.Parse(address)
		if err != nil {
			return err
		}
		host = u.Hostname()
	default:
		h, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		host = h
	}
	guard := in.n.app.cfg.Probes.Guard
	if strings.EqualFold(host, "localhost") && !guard.AllowLoopback {
		return errors.New("loopback is not probed")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return guard.Check(ip)
	}
	return nil
}

func (in *integrations) targets() []probe.Target {
	list, err := in.n.store.Probes(in.n.ctx)
	if err != nil {
		in.n.app.log.Warn("read probes", "error", err)
		return nil
	}
	var out []probe.Target
	for _, p := range list {
		out = append(out, probe.Target{ID: p.ID, Kind: probe.Kind(p.Kind), Address: p.Address, ExpectStatus: p.ExpectStatus})
	}
	return out
}

func (in *integrations) probed(r probe.Result) {
	ctx := in.n.ctx
	err := in.n.store.RecordProbeResult(ctx, store.ProbeResult{ProbeID: r.TargetID, At: r.CheckedAt, Up: r.Up,
		StatusCode: r.StatusCode, Latency: r.Latency, CertExpiresAt: r.CertExpiresAt, Error: r.Error})
	var history []store.ProbeResult
	var p store.Probe
	// The stored history is the only state, so that a restart neither repeats an
	// alert nor forgets one, and a deleted probe leaves nothing behind.
	if err == nil {
		history, err = in.n.store.RecentProbeResults(ctx, r.TargetID, probeFailures+1)
	}
	verdict, since := probeVerdict(history)
	if err == nil && verdict != probeQuiet {
		p, err = in.n.store.Probe(ctx, r.TargetID)
	}
	if err != nil {
		// Deleted while it was being checked, or the hub is stopping.
		if !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
			in.n.app.log.Warn("record probe", "error", err)
		}
		return
	}
	if verdict == probeQuiet {
		return
	}
	// Recovery has the level of the alert, so that whoever got one gets both.
	a := alert.Alert{Severity: alert.Warning, Path: "/readiness",
		Key:   "probe " + r.TargetID + " " + strconv.FormatInt(since.UnixMilli(), 10),
		Title: "Service does not respond: " + probeLabel(p), Body: r.Error}
	if verdict == probeRecovered {
		a.Key, a.Title = "probe up "+r.TargetID+" "+strconv.FormatInt(since.UnixMilli(), 10),
			"Service responds again: "+probeLabel(p)
		a.Body = ""
	}
	in.n.alert(a)
}

// probeFailures is how many checks in a row must fail before anyone is told.
const probeFailures = 3

type probeState int

const (
	probeQuiet probeState = iota
	probeDown
	probeRecovered
)

// probeVerdict says what the newest result changes, given the last
// probeFailures+1 results, newest first. since identifies the outage: the first
// failure for an alert, the recovery otherwise.
func probeVerdict(history []store.ProbeResult) (probeState, time.Time) {
	failed := func(list []store.ProbeResult) int {
		n := 0
		for n < len(list) && !list[n].Up {
			n++
		}
		return n
	}
	switch {
	case len(history) == 0:
	case !history[0].Up && failed(history) == probeFailures:
		return probeDown, history[probeFailures-1].At
	case history[0].Up && failed(history[1:]) >= probeFailures:
		return probeRecovered, history[0].At
	}
	return probeQuiet, time.Time{}
}

// probeLabel names a probe in an alert. Of its address only what cannot hold a
// password or a token is repeated: the scheme and host, or host and port.
func probeLabel(p store.Probe) string {
	address := p.Address
	if probe.Kind(p.Kind) == probe.HTTP {
		u, err := url.Parse(address)
		if err != nil || u.Host == "" {
			return p.Name
		}
		address = u.Scheme + "://" + u.Host
	} else if _, _, err := net.SplitHostPort(address); err != nil || strings.ContainsAny(address, "@/?") {
		return p.Name
	}
	return p.Name + " (" + address + ")"
}

// fromController says whether an address may call the webhooks: one the hub
// was told of, or a management server's.
func (in *integrations) fromController(ip netip.Addr) bool {
	ip = ip.Unmap()
	if slices.ContainsFunc(in.n.app.cfg.WebhookAddrs, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return true
	}
	ctx, cancel := context.WithTimeout(in.n.ctx, 5*time.Second)
	defer cancel()
	servers, err := in.n.store.Servers(ctx)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(servers, func(s store.Server) bool {
		return s.IsController && slices.Contains(slices.Concat(s.PublicIPs, s.PrivateIPs, s.EgressIPs), ip.String())
	})
}

// change records what Coolify reported, and asks it for what it left out.
func (in *integrations) change(ctx context.Context, c coolify.Change) error {
	if err := in.record(ctx, "coolify", c); err != nil {
		return err
	}
	in.enricher.Enqueue(c)
	return nil
}

// deployed records what another tool reported.
func (in *integrations) deployed(ctx context.Context, c coolify.Change) error {
	return in.record(ctx, "webhook", c)
}

func (in *integrations) record(ctx context.Context, actor string, c coolify.Change) error {
	kind := c.Kind
	if kind != core.EventDeploy && kind != core.EventServiceChanged {
		return errors.New("unexpected change kind")
	}
	_, err := in.n.store.InsertEvents(ctx, []store.Event{{ID: store.NewID(), At: c.At, Kind: kind,
		Severity: wardenv1.Severity_SEVERITY_INFO, Title: c.Title, Actor: actor, Subject: c.Subject,
		Attributes: c.Attributes}})
	return err
}

// deployments reads from Coolify with the settings of the moment.
type deployments struct{ in *integrations }

// Deployment implements coolify.DeploymentReader.
func (d deployments) Deployment(ctx context.Context, uuid string) (coolify.Deployment, error) {
	client, err := coolify.NewClient(coolify.ClientConfig{BaseURL: d.in.value(ctx, "integrations.coolify_url"),
		Token: d.in.value(ctx, "integrations.coolify_token")})
	if err != nil {
		return coolify.Deployment{}, err
	}
	return client.Deployment(ctx, uuid)
}

// zones changes Cloudflare zones with the token of the moment.
type zones struct{ in *integrations }

func (z zones) client(ctx context.Context) (*cloudflare.Client, error) {
	token := z.in.value(ctx, "integrations.cloudflare_token")
	if token == "" {
		return nil, errors.New("no Cloudflare token is configured")
	}
	return cloudflare.NewClient(cloudflare.Config{Token: token}), nil
}

// SecurityLevel implements cloudflare.Zones.
func (z zones) SecurityLevel(ctx context.Context, zoneID string) (string, error) {
	c, err := z.client(ctx)
	if err != nil {
		return "", err
	}
	return c.SecurityLevel(ctx, zoneID)
}

// SetSecurityLevel implements cloudflare.Zones.
func (z zones) SetSecurityLevel(ctx context.Context, zoneID, level string) error {
	c, err := z.client(ctx)
	if err != nil {
		return err
	}
	return c.SetSecurityLevel(ctx, zoneID, level)
}

func (in *integrations) configuredZones(ctx context.Context) []string {
	return strings.FieldsFunc(in.value(ctx, "integrations.cloudflare_zone_id"),
		func(r rune) bool { return r == ',' || r == ' ' })
}

// State implements ops.Defence.
func (in *integrations) State() ops.DefenceState {
	out := ops.DefenceState{Zones: in.configuredZones(in.n.ctx)}
	if out.Zones == nil {
		out.Zones = []string{}
	}
	for _, z := range in.attack.Active() {
		out.Active = true
		if until := z.Until; out.Until == nil || until.After(*out.Until) {
			out.Until = &until
		}
	}
	return out
}

// Set implements ops.Defence.
func (in *integrations) Set(ctx context.Context, enabled bool, d time.Duration) error {
	if !enabled {
		var active []string
		for _, z := range in.attack.Active() {
			active = append(active, z.ZoneID)
		}
		return in.attack.Disable(ctx, active)
	}
	list := in.configuredZones(ctx)
	if len(list) == 0 {
		return errors.New("no Cloudflare zone is configured")
	}
	return in.attack.Enable(ctx, list, d)
}

type replication struct{ in *integrations }

// Health implements ops.Replication.
func (r replication) Health() (*time.Duration, time.Time) {
	var seen time.Time
	if at := r.in.n.app.standbySeen.Load(); at != 0 {
		seen = time.Unix(0, at)
	}
	status := r.in.lag.Status()
	if status.LastAt.IsZero() {
		return nil, seen
	}
	return &status.Lag, seen
}

type restoreTest struct{ t *ha.RestoreTest }

// Once implements ops.RestoreTest.
func (r restoreTest) Once(ctx context.Context) error { return r.t.Once(ctx) }

// LastSuccess implements ops.RestoreTest.
func (r restoreTest) LastSuccess() time.Time { return r.t.Status().LastSuccess }
