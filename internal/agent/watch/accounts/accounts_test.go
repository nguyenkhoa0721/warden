package accounts_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/accounts"
	"warden/internal/core"
)

func TestAccounts(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "etc"), 0o755)
	set := func(passwd, group string) {
		os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(passwd), 0o644)
		os.WriteFile(filepath.Join(root, "etc/group"), []byte(group), 0o644)
	}
	set("a:x:1:1::/home/a:/bin/sh\nold:x:2:2::/:/bin/sh\n", "sudo:x:27:\ndocker:x:99:\nstaff:x:5:\n")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	d := accounts.New(fsys, &watch.MemoryBaseline{}, time.Now, slog.New(slog.DiscardHandler))
	var got []string
	emit := func(ev *wardenv1.Event) {
		got = append(got, ev.Kind+" "+ev.Subject+" "+ev.Attributes[core.AttrGroup]+ev.Attributes[watch.AttrChange])
	}
	if err := d.Check(context.Background(), emit); err != nil {
		t.Fatal(err)
	}
	// eve's primary group is docker, so she is a member without being listed.
	set("a:x:0:1::/home/a:/bin/sh\neve:x:3:99::/home/eve:/bin/sh\n", "sudo:x:27:a\ndocker:x:99:\nstaff:x:5:a\n")
	if err := d.Check(context.Background(), emit); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"account.group_member_added a sudo", "account.group_member_added eve docker",
		"account.user_added a modified", "account.user_added eve added", "account.user_removed old removed"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}
