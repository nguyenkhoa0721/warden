package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"

	"warden/internal/agent/watch"
)

const (
	cscli         = "/usr/bin/cscli"
	maxAlerts     = 100
	maxAlertBytes = 8 << 20
)

var wafArgs = []string{"alerts", "list", "--kind", "waf", "-o", "json", "--limit", strconv.Itoa(maxAlerts)}

func (r *Runner) wafRequests(ctx context.Context) ([]Finding, error) {
	if _, err := r.o.FS.Stat(cscli); errors.Is(err, fs.ErrNotExist) {
		return []Finding{{Level: LevelInfo, Title: "CrowdSec is not installed",
			Detail: "This server has no cscli, so there are no web request alerts to show."}}, nil
	}
	out, err := r.o.Command(ctx, cscli, wafArgs...)
	if err != nil {
		return nil, fmt.Errorf("list web request alerts: %w", err)
	}
	return parseAlerts(out)
}

type alert struct {
	CreatedAt   string `json:"created_at"`
	StartAt     string `json:"start_at"`
	Scenario    string `json:"scenario"`
	Message     string `json:"message"`
	EventsCount int64  `json:"events_count"`
	Source      struct {
		IP    string `json:"ip"`
		Value string `json:"value"`
	} `json:"source"`
}

// parseAlerts reads cscli's JSON. Requests from anywhere end up in it, so each
// alert is read by itself and every value is bounded.
func parseAlerts(out []byte) ([]Finding, error) {
	var list []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(out), &list); err != nil {
		return nil, errors.New("cscli returned something other than a list of alerts")
	}
	var findings []Finding
	unread := 0
	for _, raw := range list[:min(len(list), maxAlerts)] {
		var a alert
		if err := json.Unmarshal(raw, &a); err != nil {
			unread++
			continue
		}
		at, ip := a.CreatedAt, a.Source.IP
		if at == "" {
			at = a.StartAt
		}
		if ip == "" {
			ip = a.Source.Value
		}
		findings = append(findings, Finding{Level: LevelInfo, Title: "A web request matched a filtering rule",
			Detail: "In log-only mode the request was let through.",
			Untrusted: map[string]string{
				"at": watch.Clean(at, 64), "rule": watch.Clean(a.Scenario, 200), "source_ip": watch.Clean(ip, 64),
				"events": strconv.FormatInt(a.EventsCount, 10), "message": watch.Clean(a.Message, maxValue),
			}})
	}
	if unread > 0 {
		findings = append(findings, Finding{Level: LevelWarning, Title: "Some alerts could not be read",
			Detail: plural(unread, "alert") + " had an unexpected form."})
	}
	return findings, nil
}
