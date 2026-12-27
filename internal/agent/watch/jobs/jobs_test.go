package jobs_test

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
	"warden/internal/agent/watch/jobs"
)

func TestJobs(t *testing.T) {
	root := t.TempDir()
	write := func(p, c string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(c), 0o644)
	}
	write("etc/cron.d/a", "1")
	write("etc/systemd/system/gone.service", "1")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	d := jobs.New(fsys, &watch.MemoryBaseline{}, time.Now, slog.New(slog.DiscardHandler))
	var got []string
	emit := func(ev *wardenv1.Event) {
		got = append(got, ev.Kind+" "+ev.Attributes[jobs.AttrJobType]+" "+ev.Subject)
	}
	if err := d.Check(context.Background(), emit); err != nil {
		t.Fatal(err)
	}
	write("etc/cron.d/a", "2")
	write("var/spool/cron/crontabs/root", "* * * * * x")
	write("etc/systemd/system/x.timer", "t")
	write("etc/systemd/system/x.service.d/o.conf", "o")
	write("var/spool/cron/atjobs/a0001", "j")
	os.MkdirAll(filepath.Join(root, "etc/systemd/system/multi-user.target.wants"), 0o755)
	os.Symlink("../x.service", filepath.Join(root, "etc/systemd/system/multi-user.target.wants/x.service"))
	os.Remove(filepath.Join(root, "etc/systemd/system/gone.service"))
	if err := d.Check(context.Background(), emit); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{
		"job.added at /var/spool/cron/atjobs/a0001",
		"job.added cron /var/spool/cron/crontabs/root",
		"job.added service /etc/systemd/system/multi-user.target.wants/x.service",
		"job.added service /etc/systemd/system/x.service.d/o.conf",
		"job.added timer /etc/systemd/system/x.timer",
		"job.changed cron /etc/cron.d/a",
		"job.removed service /etc/systemd/system/gone.service",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}
