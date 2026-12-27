package runtime

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

const netWatchPeriod = time.Minute

// sshOpen reports whether a policy lets anyone reach a TCP port.
func sshOpen(spec *wardenv1.FirewallSpec, port uint16) bool {
	if spec.GetProtected().GetSshPort() == uint32(port) {
		return true
	}
	for _, rule := range spec.GetRules() {
		if rule.GetProtocol() != wardenv1.Protocol_PROTOCOL_TCP {
			continue
		}
		for _, r := range rule.GetPorts() {
			if uint32(port) >= r.GetFirst() && uint32(port) <= max(r.GetLast(), r.GetFirst()) {
				return true
			}
		}
	}
	return false
}

// closedSSH reports, once each, ports sshd has moved to that the enforced
// policy keeps shut: the next person to log in would be locked out.
type closedSSH struct {
	status func(ctx context.Context) (firewall.Status, error)
	ports  func(ctx context.Context) []uint16
	emit   watch.Emit
	told   []uint16
}

func (c *closedSSH) check(ctx context.Context) error {
	st, err := c.status(ctx)
	if err != nil {
		return err
	}
	var closed []uint16
	if st.Firewall.GetMode() == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
		for _, p := range c.ports(ctx) {
			if !sshOpen(st.Firewall, p) {
				closed = append(closed, p)
			}
		}
	}
	for _, p := range closed {
		if slices.Contains(c.told, p) {
			continue
		}
		port := strconv.Itoa(int(p))
		c.emit(watch.High(core.EventFirewall, "sshd port "+port, map[string]string{
			core.AttrPort: port, core.AttrProtocol: "tcp",
			"reason": "sshd listens on port " + port + ", which the enforced firewall policy does not open",
		}))
	}
	c.told = closed
	return nil
}

// conntrackWatch reports a connection tracking table that is filling up: when
// it is full, the kernel drops packets.
type conntrackWatch struct {
	usage func() (count, limit uint64, ok bool)
	// giveUp removes the observing ruleset if it is why connections are
	// tracked at all.
	giveUp func(ctx context.Context) (bool, error)
	emit   watch.Emit
	told   bool
}

func (c *conntrackWatch) check(ctx context.Context) error {
	count, limit, ok := c.usage()
	if !ok || limit == 0 {
		return nil
	}
	percent := float64(count) * 100 / float64(limit)
	removed := false
	var err error
	if percent >= 90 {
		removed, err = c.giveUp(ctx)
	}
	switch {
	case removed || percent >= 80 && !c.told:
		subject, reason := "conntrack", "the connection tracking table is filling up; the kernel drops packets when it is full"
		if removed {
			subject = "conntrack observe off"
			reason = "the connection tracking table is nearly full, so the observe-only ruleset that started the tracking was removed; traffic is no longer observed"
		}
		c.told = true
		c.emit(watch.High(core.EventFirewall, subject, map[string]string{
			"count": strconv.FormatUint(count, 10), "max": strconv.FormatUint(limit, 10), "reason": reason,
		}))
	case percent < 60:
		c.told = false
	}
	return err
}

// watchEvery runs the checks now and then once a period, together, so that an
// idle agent wakes once for all of them.
func watchEvery(ctx context.Context, period time.Duration, log *slog.Logger, checks ...func(context.Context) error) error {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		for _, check := range checks {
			// What cannot be read now is asked again.
			if err := check(sctx); err != nil && ctx.Err() == nil {
				log.Warn("network watch", "error", err)
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
