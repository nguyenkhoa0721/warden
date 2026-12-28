package ops

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/detect"
)

const maxPackages = 100

// dnf names have capitals. A leading letter or digit keeps a name from being
// read as an option.
var packagePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,100}$`)

// packagesUpdate installs pending security updates, one server first.
func (b *builder) packagesUpdate(params json.RawMessage) error {
	var p struct {
		ServerIDs []string `json:"server_ids"`
		Packages  []string `json:"packages"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	slices.Sort(p.ServerIDs)
	ids := slices.Compact(p.ServerIDs)
	slices.Sort(p.Packages)
	packages := slices.Compact(p.Packages)
	if len(ids) == 0 || len(ids) > 100 {
		return invalid("Select at least one server")
	}
	if len(packages) > maxPackages || slices.ContainsFunc(packages, func(n string) bool { return !packagePattern.MatchString(n) }) {
		return invalid("Package list is not valid: at most %d package names", maxPackages)
	}
	busy, err := b.s.rolloutRunning(b.ctx)
	if err != nil {
		return err
	}
	if busy {
		return conflict("Do not update packages while the firewall is changing or another update is running")
	}
	what := "Install all pending security updates"
	if len(packages) > 0 {
		what = "Install security updates of " + strings.Join(packages, ", ")
	}
	for i, id := range ids {
		v, err := b.server(id)
		if err != nil {
			return err
		}
		n, err := b.command(id, packagesTTL, func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdatePackages{UpdatePackages: &wardenv1.UpdatePackages{Packages: packages}}
		})
		if err != nil {
			return err
		}
		b.add(stageOf(i, len(ids)), id, n)
		b.note(id, []string{what}, nil)
		b.warn("warning", id, "Services may restart while packages are updated on "+v.Name)
		if v.IsController {
			b.warn("warning", id, v.Name+" is a management server, so containers and deploys may be interrupted")
		}
	}
	count := "all pending security updates"
	if len(packages) > 0 {
		count = quantity(len(packages), "package")
	}
	b.plan.Summary = fmt.Sprintf("Update %s on %s", count, b.names(ids))
	return nil
}

func (b *builder) sshKeyRemove(params json.RawMessage) error {
	var p struct {
		ServerID    string `json:"server_id"`
		User        string `json:"user"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if !detect.ValidSSHKey(p.User, p.Fingerprint) {
		return invalid("Give a user name and the SHA256:... fingerprint of the key")
	}
	b.warn("warning", p.ServerID, "Whoever holds this key can no longer log in as "+p.User+
		"; make sure there is another way in")
	if p.User == "root" {
		b.warn("info", p.ServerID, "The server refuses to remove root's last key")
	}
	return b.simple(p.ServerID, "Remove SSH key "+p.Fingerprint+" of user "+p.User, func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RemoveSshKey{RemoveSshKey: &wardenv1.RemoveSshKey{User: p.User, Fingerprint: p.Fingerprint}}
	})
}

func (b *builder) jobRemove(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		Path     string `json:"path"`
		SHA256   string `json:"sha256"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if !detect.ValidJob(p.Path, p.SHA256) {
		return invalid("Give the full path of the job file and the SHA-256 of its content")
	}
	b.warn("warning", p.ServerID, "The job stops running; its file moves into the agent's quarantine")
	return b.simple(p.ServerID, "Remove scheduled job "+p.Path, func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RemoveJob{RemoveJob: &wardenv1.RemoveJob{Path: p.Path, Sha256: p.SHA256}}
	})
}
