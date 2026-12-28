package process

import (
	"context"
	"path"
	"strings"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

// Container is a Docker container starting or stopping. A source should also
// report the containers already running when it starts.
type Container struct {
	ID, Name, Image string
	Started         bool // false means stopped
	Privileged      bool
	Mounts          []string // source paths on the host
}

// ContainerSource reports containers until ctx ends.
type ContainerSource interface {
	Run(ctx context.Context, report func(Container)) error
}

// Containers turns container changes into events.
type Containers struct {
	Source ContainerSource

	flagged map[string]bool
}

// Name implements watch.Watcher.
func (c *Containers) Name() string { return "containers" }

// Run implements watch.Watcher.
func (c *Containers) Run(ctx context.Context, emit watch.Emit) error {
	return c.Source.Run(ctx, func(ct Container) { c.Handle(ct, emit) })
}

// platformContainer recognises the own containers of a deploy platform, so far
// Coolify's. A name alone is not enough, since
// anyone who starts a container picks it.
func platformContainer(c Container) bool {
	name := strings.TrimPrefix(c.Name, "/")
	if strings.HasPrefix(c.Image, "ghcr.io/coollabsio/") {
		return true
	}
	image, _, _ := strings.Cut(c.Image, ":")
	return name == "coolify-proxy" && (image == "traefik" || image == "caddy" || image == "lucaslorentz/caddy-docker-proxy")
}

// Handle reports one change. It must not be called concurrently.
func (c *Containers) Handle(ct Container, emit watch.Emit) {
	name := strings.TrimPrefix(ct.Name, "/")
	attrs := func() map[string]string {
		return map[string]string{core.AttrContainerID: ct.ID, "image": ct.Image}
	}
	if !ct.Started {
		delete(c.flagged, ct.ID)
		emit(watch.Info(core.EventContainerStopped, name, attrs()))
		return
	}
	emit(watch.Info(core.EventContainerStarted, name, attrs()))
	indicator, mount := "", ""
	if ct.Privileged {
		indicator = PrivilegedContainer
	}
	for _, m := range ct.Mounts {
		if p := path.Clean(m); p == "/" || path.Base(p) == "docker.sock" || p == "/run" || p == "/var/run" {
			indicator, mount = SensitiveMount, p
			break
		}
	}
	if indicator == "" || platformContainer(ct) || c.flagged[ct.ID] || len(c.flagged) >= maxReported {
		return
	}
	if c.flagged == nil {
		c.flagged = map[string]bool{}
	}
	c.flagged[ct.ID] = true
	a := attrs()
	a[core.AttrIndicator], a[core.AttrPath] = indicator, mount
	if ct.Privileged {
		a["privileged"] = "true"
	}
	emit(watch.High(core.EventContainerPrivileged, name, a))
}
