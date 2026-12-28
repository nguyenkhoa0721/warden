package signer_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/signer"
)

func TestSignerDescribesHostChangesAndLetsAnOperatorApprove(t *testing.T) {
	e := newEnv(t)
	operator := e.add("op", signer.RoleOperator)
	viewer := e.add("view", signer.RoleViewer)
	fingerprint := "SHA256:" + strings.Repeat("a", 43)
	long := make([]string, 90)
	for i := range long {
		long[i] = "libexample-package"
	}
	for _, c := range []struct {
		body func(*wardenv1.Command)
		want []string
	}{
		{func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdatePackages{UpdatePackages: &wardenv1.UpdatePackages{Packages: long}}
		}, []string{"update_packages", "90 packages"}},
		{func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdatePackages{UpdatePackages: &wardenv1.UpdatePackages{}}
		}, []string{"all pending security updates"}},
		{func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_RemoveSshKey{RemoveSshKey: &wardenv1.RemoveSshKey{User: "deploy", Fingerprint: fingerprint}}
		}, []string{"deploy", fingerprint}},
		{func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_RemoveJob{RemoveJob: &wardenv1.RemoveJob{Path: "/etc/cron.d/x", Sha256: strings.Repeat("c", 64)}}
		}, []string{"/etc/cron.d/x", strings.Repeat("c", 64)}},
	} {
		if _, err := approve(e, viewer, e.cmd(c.body)); err == nil {
			t.Error("a viewer approved")
		}
		if _, err := approve(e, operator, e.cmd(c.body)); err != nil {
			t.Fatal(err)
		}
		log, err := os.ReadFile(filepath.Join(e.dir, "signed.log"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(string(log), want) {
				t.Errorf("the signer's record lacks %q", want)
			}
		}
	}
}
