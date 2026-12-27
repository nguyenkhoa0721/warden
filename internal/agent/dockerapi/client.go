// Package dockerapi is a small client for the Docker Engine API over its Unix
// socket. It only reads, except for Pause and Unpause.
//
// Every string it returns (names, images, labels, mount paths, event details)
// may have been written by an attacker: treat it as data. Event details can
// contain command lines with secrets and must be redacted before they are
// stored or sent.
package dockerapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// DefaultSocket is where Docker listens unless configured otherwise.
const DefaultSocket = "/var/run/docker.sock"

// MaxContainers is the most containers Containers returns.
const MaxContainers = 500

const (
	maxResponseBytes = 8 << 20
	requestTimeout   = 10 * time.Second
)

var (
	// ErrUnavailable means Docker is not installed or not running.
	ErrUnavailable = errors.New("docker unavailable")
	// ErrNotFound means there is no such container.
	ErrNotFound = errors.New("no such container")
	// ErrBadID means a container reference is not a valid ID or name.
	ErrBadID = errors.New("invalid container id")

	validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)
)

// Client talks to one Docker daemon. It is safe for concurrent use.
type Client struct {
	http *http.Client
}

// New returns a client for the socket at path. It does not connect.
func New(path string) *Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &Client{http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		},
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second,
	}}}
}

// Port is a container port published on the host.
type Port struct {
	IP          string
	PublicPort  uint16
	PrivatePort uint16
	Protocol    string // "tcp" or "udp"
}

// Mount is a volume or bind mount of a container.
type Mount struct {
	Source      string
	Destination string
	ReadWrite   bool
}

// Container describes one container. Environment variables and the command are
// deliberately not decoded.
type Container struct {
	ID           string
	Name         string // without the leading slash
	Image        string // the reference the container was created from
	State        string // "running", "paused", "exited", ...
	PID          int    // host PID of the first process, 0 when not running
	RestartCount int
	Privileged   bool
	NetworkMode  string
	PIDMode      string
	CapAdd       []string
	CgroupParent string
	Labels       map[string]string
	Ports        []Port // filled by Containers only
	Mounts       []Mount
}

type listEntry struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string
		PrivatePort uint16
		PublicPort  uint16
		Type        string
	} `json:"Ports"`
}

type inspectEntry struct {
	ID           string `json:"Id"`
	Name         string
	RestartCount int
	State        struct {
		Status string
		Pid    int
	}
	Config struct {
		Image  string
		Labels map[string]string
	}
	HostConfig struct {
		Privileged   bool
		NetworkMode  string
		PidMode      string
		CapAdd       []string
		CgroupParent string
	}
	Mounts []struct {
		Source      string
		Destination string
		RW          bool
	}
}

// Containers lists all containers, running or not, and inspects each for its
// PID and restart count. A container removed in between is left out.
func (c *Client) Containers(ctx context.Context) ([]Container, error) {
	var list []listEntry
	if err := c.get(ctx, "/containers/json?all=1", &list); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	if len(list) > MaxContainers {
		list = list[:MaxContainers]
	}
	out := make([]Container, 0, len(list))
	for _, e := range list {
		ct, err := c.Inspect(ctx, e.ID)
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case errors.Is(err, ErrUnavailable) || ctx.Err() != nil:
			return nil, err
		case err != nil:
			// One unreadable container must not hide the others.
			ct = Container{ID: e.ID, Image: e.Image, State: e.State, Labels: e.Labels}
			if len(e.Names) > 0 {
				ct.Name = strings.TrimPrefix(e.Names[0], "/")
			}
		}
		for _, p := range e.Ports {
			if p.PublicPort != 0 {
				ct.Ports = append(ct.Ports, Port{IP: p.IP, PublicPort: p.PublicPort, PrivatePort: p.PrivatePort, Protocol: p.Type})
			}
		}
		out = append(out, ct)
	}
	return out, nil
}

// Inspect describes one container, named by ID or name.
func (c *Client) Inspect(ctx context.Context, id string) (Container, error) {
	if !validID.MatchString(id) {
		return Container{}, ErrBadID
	}
	var e inspectEntry
	if err := c.get(ctx, "/containers/"+id+"/json", &e); err != nil {
		return Container{}, fmt.Errorf("inspect container: %w", err)
	}
	ct := Container{
		ID: e.ID, Name: strings.TrimPrefix(e.Name, "/"), Image: e.Config.Image,
		State: e.State.Status, PID: e.State.Pid, RestartCount: e.RestartCount,
		Privileged: e.HostConfig.Privileged, NetworkMode: e.HostConfig.NetworkMode,
		PIDMode: e.HostConfig.PidMode, CapAdd: e.HostConfig.CapAdd,
		CgroupParent: e.HostConfig.CgroupParent, Labels: e.Config.Labels,
	}
	for _, m := range e.Mounts {
		ct.Mounts = append(ct.Mounts, Mount{Source: m.Source, Destination: m.Destination, ReadWrite: m.RW})
	}
	return ct, nil
}

// Stats is one reading of a container's resource use.
type Stats struct {
	CPUTotalNanos uint64 // cumulative; take two readings for a rate
	MemoryBytes   uint64 // excluding reclaimable page cache
}

// Stats reads a container once, without waiting for a second sample. It is a
// fallback for hosts where the cgroup files cannot be read.
func (c *Client) Stats(ctx context.Context, id string) (Stats, error) {
	if !validID.MatchString(id) {
		return Stats{}, ErrBadID
	}
	var v struct {
		CPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
		} `json:"cpu_stats"`
		Memory struct {
			Usage uint64            `json:"usage"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
	}
	if err := c.get(ctx, "/containers/"+id+"/stats?stream=false&one-shot=true", &v); err != nil {
		return Stats{}, fmt.Errorf("container stats: %w", err)
	}
	mem := v.Memory.Usage
	if cache := v.Memory.Stats["inactive_file"]; cache < mem {
		mem -= cache
	}
	return Stats{CPUTotalNanos: v.CPU.Usage.Total, MemoryBytes: mem}, nil
}

// Pause freezes every process of a container.
func (c *Client) Pause(ctx context.Context, id string) error {
	return c.post(ctx, id, "pause")
}

// Unpause resumes a paused container.
func (c *Client) Unpause(ctx context.Context, id string) error {
	return c.post(ctx, id, "unpause")
}

func (c *Client) post(ctx context.Context, id, action string) error {
	if !validID.MatchString(id) {
		return ErrBadID
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	res, err := c.do(ctx, http.MethodPost, "/containers/"+id+"/"+action)
	if err != nil {
		return fmt.Errorf("%s container: %w", action, err)
	}
	return res.Body.Close()
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	res, err := c.do(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return errors.New("response too large")
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// do sends one request and turns every non-2xx answer into an error.
func (c *Client) do(ctx context.Context, method, path string) (*http.Response, error) {
	u, err := url.Parse("http://docker" + path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOTSOCK) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	if res.StatusCode/100 == 2 {
		return res, nil
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
	return nil, fmt.Errorf("docker answered %d: %q", res.StatusCode, msg)
}
