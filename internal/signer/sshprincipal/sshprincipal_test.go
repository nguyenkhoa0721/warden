package sshprincipal_test

import (
	"testing"

	"warden/internal/signer/sshprincipal"
)

func TestDefinitions(t *testing.T) {
	want := "# Managed by Warden.\nTrustedUserCAKeys /etc/ssh/warden/ca.pub\nAuthorizedPrincipalsFile /etc/ssh/warden/principals/%u\nLogLevel VERBOSE\n"
	if sshprincipal.Fragment != want {
		t.Fatalf("%q", sshprincipal.Fragment)
	}
	name, content, err := sshprincipal.File("srv_1", "root")
	if err != nil || name != "/etc/ssh/warden/principals/root" || string(content) != "srv_1:root\n" {
		t.Fatal(name, string(content), err)
	}
	for _, bad := range [][2]string{{"", "root"}, {"a:b", "root"}, {"srv_1", ""}, {"srv_1", "../x"}, {"srv_1", "a:b"}, {"srv 1", "root"}, {"srv_1", "root\nx"}} {
		if _, _, err := sshprincipal.File(bad[0], bad[1]); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
