package coolify_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"warden/internal/core"
	"warden/internal/hub/adapter/coolify"
)

type reader struct {
	calls int
	block chan struct{}
}

func (r *reader) Deployment(ctx context.Context, uuid string) (coolify.Deployment, error) {
	r.calls++
	if r.block != nil {
		<-r.block
	}
	if r.calls == 1 {
		return coolify.Deployment{}, errors.New("not yet")
	}
	commit := "0123abcd"
	if uuid == "head" {
		commit = "HEAD"
	}
	return coolify.Deployment{Commit: commit, CommitMessage: "fix login"}, nil
}

type completer chan map[string]string

func (c completer) CompleteDeployment(_ context.Context, _ string, a map[string]string) error {
	c <- a
	return nil
}

func TestEnricher(t *testing.T) {
	r, done := &reader{}, make(completer, 4)
	now := make(chan time.Time)
	close(now)
	e, err := coolify.NewEnricher(coolify.EnricherOptions{Reader: r, Completer: done, Workers: 1, Queue: 2,
		After: func(time.Duration) <-chan time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	change := func(kind, id string) coolify.Change {
		return coolify.Change{Kind: kind, Attributes: map[string]string{coolify.AttrDeploymentUUID: id}}
	}
	e.Enqueue(change(core.EventServiceChanged, "x"))
	e.Enqueue(change(core.EventDeploy, "../x"))
	e.Enqueue(change(core.EventDeploy, "d1"))
	e.Enqueue(change(core.EventDeploy, "head"))
	e.Enqueue(change(core.EventDeploy, "dropped")) // full queue must not block
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { e.Run(ctx); close(stopped) }()
	first, second := <-done, <-done
	cancel()
	<-stopped
	if first[coolify.AttrCommit] != "0123abcd" || first[coolify.AttrCommitMessage] != "fix login" {
		t.Errorf("first %v", first)
	}
	if _, ok := second[coolify.AttrCommit]; ok || r.calls != 3 {
		t.Errorf("second %v after %d calls", second, r.calls)
	}
}
