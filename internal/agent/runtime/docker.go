package runtime

import (
	"context"
	"log/slog"
	"time"

	"warden/internal/agent/collect"
	"warden/internal/agent/dockerapi"
	"warden/internal/agent/watch/process"
)

type dockerClient interface {
	Containers(ctx context.Context) ([]dockerapi.Container, error)
	Inspect(ctx context.Context, id string) (dockerapi.Container, error)
	Events(ctx context.Context, out chan<- dockerapi.Event, onError func(error)) error
}

// dockerSource implements process.ContainerSource over the Docker API.
type dockerSource struct {
	docker dockerClient
	retry  time.Duration
	log    *slog.Logger
}

func containerOf(c dockerapi.Container, started bool) process.Container {
	out := process.Container{
		ID: c.ID, Name: collect.RedactLine(c.Name), Image: collect.RedactLine(c.Image),
		Started: started, Privileged: c.Privileged,
	}
	for _, m := range c.Mounts {
		out.Mounts = append(out.Mounts, m.Source)
	}
	return out
}

// Run reports the containers already running, then each start and stop.
func (s *dockerSource) Run(ctx context.Context, report func(process.Container)) error {
	// Listening first means nothing falls between the list and the stream.
	events := make(chan dockerapi.Event, 64)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.docker.Events(ctx, events, func(err error) { s.log.Debug("docker events", "error", err) })
	}()
	defer func() { cancel(); <-done }()

	for {
		list, err := s.docker.Containers(ctx)
		if err == nil {
			for _, c := range list {
				if c.State == "running" || c.State == "paused" {
					report(containerOf(c, true))
				}
			}
			break
		}
		s.log.Debug("list containers", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.retry):
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case e := <-events:
			switch e.Action {
			case "start":
				c, err := s.docker.Inspect(ctx, e.ID)
				if err != nil {
					// Gone already: report what the event says.
					c = dockerapi.Container{ID: e.ID, Name: e.Attributes["name"], Image: e.Attributes["image"]}
				}
				report(containerOf(c, true))
			case "die":
				report(containerOf(dockerapi.Container{ID: e.ID, Name: e.Attributes["name"], Image: e.Attributes["image"]}, false))
			}
		}
	}
}
