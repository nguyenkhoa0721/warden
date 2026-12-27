package check

import (
	"context"
	"errors"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"warden/internal/agent/dockerapi"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/ports"
)

func (r *Runner) dockerExposure(ctx context.Context) ([]Finding, error) {
	noDocker := []Finding{{Level: LevelInfo, Title: "No Docker", Detail: "Docker is not running on this server."}}
	if r.o.Docker == nil {
		return noDocker, nil
	}
	list, err := r.o.Docker.Containers(ctx)
	if errors.Is(err, dockerapi.ErrUnavailable) {
		return noDocker, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range list {
		add := func(level, title, detail string, extra ...string) {
			data := map[string]string{"container": c.Name, "image": c.Image, "state": c.State}
			for i := 0; i+1 < len(extra); i += 2 {
				data[extra[i]] = extra[i+1]
			}
			out = append(out, Finding{Level: level, Title: title, Detail: detail, Untrusted: data})
		}
		if c.Privileged {
			add(LevelDanger, "Container runs in privileged mode", "The container has nearly full control of the server.")
		}
		for _, m := range c.Mounts {
			switch p := path.Clean(m.Source); {
			case p == "/":
				add(LevelDanger, "Container mounts the whole disk of the server", "The container can read every file on the server.", "path", p)
			case path.Base(p) == "docker.sock" || p == "/run" || p == "/var/run":
				add(LevelDanger, "Container can reach the Docker socket", "Anyone who controls this container can control the whole server.", "path", p)
			}
		}
		if c.NetworkMode == "host" {
			add(LevelWarning, "Container shares the network of the server", "Container ports bypass Docker network isolation.")
		}
		if c.PIDMode == "host" {
			add(LevelWarning, "Container can see every process on the server", "The container shares the PID namespace of the server.")
		}
		var published []string
		for _, p := range c.Ports {
			if a, err := netip.ParseAddr(p.IP); err == nil && a.IsUnspecified() {
				published = append(published, strconv.Itoa(int(p.PublicPort))+"/"+p.Protocol)
			}
		}
		if len(published) > 0 {
			slices.Sort(published) // IPv4 and IPv6 list the same port
			add(LevelWarning, "Container listens on every address", "Check the firewall, or listen only on 127.0.0.1 or a private address.",
				"ports", strings.Join(slices.Compact(published), ", "))
		}
	}
	return out, nil
}

// Services that should not be reachable from outside.
var sensitivePorts = map[uint16]bool{2375: true, 2376: true, 3306: true, 5432: true, 6379: true, 9200: true, 11211: true, 27017: true}

func (r *Runner) listeningPorts(ctx context.Context) ([]Finding, error) {
	open, err := ports.Snapshot(r.o.FS)
	if err != nil {
		return nil, err
	}
	inodes := map[string]bool{}
	for _, inode := range open {
		inodes[inode] = true
	}
	owners := r.o.FS.SocketOwners(inodes)
	keys := make([]string, 0, len(open))
	for k := range open {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []Finding
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		protocol, address, _ := strings.Cut(key, " ")
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Addr().IsLoopback() || ap.Addr().IsLinkLocalUnicast() {
			continue
		}
		f := Finding{Level: LevelInfo, Title: "Listening on a private address", Detail: "Open to the private network.",
			Untrusted: map[string]string{"protocol": protocol, "address": ap.Addr().String(), "port": strconv.Itoa(int(ap.Port()))}}
		if ap.Addr().IsUnspecified() || !ap.Addr().IsPrivate() {
			f.Title, f.Detail = "Public listening port", "Reachable from outside if the firewall does not block it."
			if sensitivePorts[ap.Port()] {
				f.Level, f.Title = LevelWarning, "Database or admin service listens publicly"
			}
		}
		if pid, ok := owners[open[key]]; ok {
			if p, err := r.o.FS.Process(pid); err == nil {
				f.Untrusted["pid"], f.Untrusted["process"], f.Untrusted["exe"] = strconv.Itoa(pid), p.Comm, p.Exe
				if p.Container != "" {
					f.Untrusted["container_id"] = watch.Clean(p.Container, 64)
				}
			}
		}
		out = append(out, f)
	}
	return out, nil
}
