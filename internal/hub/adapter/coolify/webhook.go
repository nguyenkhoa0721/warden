// Package coolify reads what Coolify has to say: its notification webhook and
// a few read-only API calls. The same webhook, without Coolify's name on it,
// takes deploys reported by any other tool in the same shape.
//
// Coolify signs nothing, so the webhook is protected by a secret in the path
// and by the sender's address. Notification payloads name the deployment but
// carry neither commit nor author. The commit and its message come from the API
// (Client.Deployment); no author is available from either.
package coolify

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"warden/internal/core"
)

// Notification is the part of a webhook payload Warden reads. Every string was
// written outside the hub. Command output and error text are left out because
// they can hold secrets.
type Notification struct {
	Event   string `json:"event"`
	Success bool   `json:"success"`

	ApplicationName string `json:"application_name"`
	ApplicationUUID string `json:"application_uuid"`
	DeploymentUUID  string `json:"deployment_uuid"`
	Project         string `json:"project"`
	Environment     string `json:"environment"`
	FQDN            string `json:"fqdn"`
	PullRequestID   int    `json:"pull_request_id"`
	Status          string `json:"status"`
	ResourceName    string `json:"resource_name"`
	ResourceUUID    string `json:"resource_uuid"`
	ContainerName   string `json:"container_name"`
	ServerName      string `json:"server_name"`
	ServerUUID      string `json:"server_uuid"`

	// Sent by other tools. Coolify sends none of them.
	Commit        string `json:"commit"`
	CommitMessage string `json:"commit_message"`
	Author        string `json:"author"`
}

// Change is a notification as an entry of the change timeline.
type Change struct {
	Kind       string // core.EventDeploy or core.EventServiceChanged
	At         time.Time
	Title      string            // written by the hub
	Subject    string            // untrusted
	Attributes map[string]string // untrusted
}

// ParseNotification decodes a payload. Unknown fields are ignored, and a known
// field of an unexpected type is left empty.
func ParseNotification(body []byte) (Notification, error) {
	var n Notification
	err := json.Unmarshal(body, &n)
	var wrongType *json.UnmarshalTypeError
	if err != nil && !errors.As(err, &wrongType) {
		return Notification{}, errors.New("coolify: payload is not JSON")
	}
	if n.Event == "" || len(n.Event) > 64 {
		return Notification{}, errors.New("coolify: payload has no event")
	}
	return n, nil
}

type wording struct{ kind, title, plain string }

var changes = map[string]wording{
	"deployment_success":          {core.EventDeploy, "Coolify deployment succeeded", "Deployment succeeded"},
	"deployment_failed":           {core.EventDeploy, "Coolify deployment failed", "Deployment failed"},
	"status_changed":              {core.EventServiceChanged, "Coolify resource status changed", "Service status changed"},
	"restart_limit_reached":       {core.EventServiceChanged, "Coolify restart limit reached", "Restart limit reached"},
	"container_restarted":         {core.EventServiceChanged, "Coolify restarted a container", "A container was restarted"},
	"server_reachable":            {core.EventServiceChanged, "Coolify can reach a server again", "A server can be reached again"},
	"server_unreachable":          {core.EventServiceChanged, "Coolify cannot reach a server", "A server cannot be reached"},
	"server_ssh_host_key_changed": {core.EventServiceChanged, "SSH host key of a server changed", "SSH host key of a server changed"},
}

// Change returns the timeline entry, or false when the event records no change.
func (n Notification) Change() (Change, bool) { return n.change(false) }

// change words the entry for Coolify, or plainly for any other sender.
func (n Notification) change(plain bool) (Change, bool) {
	c, ok := changes[n.Event]
	if !ok {
		return Change{}, false
	}
	out := Change{Kind: c.kind, Title: c.title, Attributes: map[string]string{}}
	add := func(k, v string) {
		if v = bound(v); v != "" {
			out.Attributes[k] = v
		}
	}
	if plain {
		out.Title = c.plain
		add("event", n.Event)
		add(AttrCommit, n.Commit)
		add(AttrCommitMessage, n.CommitMessage)
		add("author", n.Author)
	} else {
		add("coolify_event", n.Event)
	}
	add("application", n.ApplicationName)
	add("application_uuid", n.ApplicationUUID)
	add("deployment_uuid", n.DeploymentUUID)
	add("project", n.Project)
	add("environment", n.Environment)
	add("fqdn", n.FQDN)
	add("status", n.Status)
	add("resource", n.ResourceName)
	add("resource_uuid", n.ResourceUUID)
	add("container", n.ContainerName)
	add("server", n.ServerName)
	add("server_uuid", n.ServerUUID)
	if n.PullRequestID > 0 {
		add("pull_request_id", strconv.Itoa(n.PullRequestID))
	}
	for _, s := range []string{n.ApplicationName, n.ResourceName, n.ContainerName, n.ServerName} {
		if out.Subject = bound(s); out.Subject != "" {
			break
		}
	}
	return out, true
}

// bound cuts a value to the attribute limit and drops control characters.
func bound(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > core.MaxAttributeBytes {
		s = s[:core.MaxAttributeBytes]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

const (
	maxBody    = 256 << 10
	maxSeen    = 256
	seenWindow = 5 * time.Minute
)

// ReceiverConfig configures the webhook endpoint.
type ReceiverConfig struct {
	Secret string // at least 24 characters
	// Plain is for senders other than Coolify: no vendor in the wording.
	Plain   bool
	Allowed func(netip.Addr) bool               // whether this is Coolify's address
	Sink    func(context.Context, Change) error // stores the change
	Now     func() time.Time
	Logger  *slog.Logger
}

// Receiver serves POST /api/v1/hooks/coolify/{secret}. It expects the pattern
// to name the path value "secret" and the connection to come from Coolify
// directly: forwarding headers are not read.
type Receiver struct {
	secret [32]byte
	c      ReceiverConfig

	mu   sync.Mutex
	seen map[[32]byte]time.Time
}

// NewReceiver checks the configuration.
func NewReceiver(c ReceiverConfig) (*Receiver, error) {
	if len(c.Secret) < 24 {
		return nil, errors.New("coolify: webhook secret must be at least 24 characters")
	}
	if c.Allowed == nil || c.Sink == nil {
		return nil, errors.New("coolify: an address check and a sink are required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	r := &Receiver{secret: sha256.Sum256([]byte(c.Secret)), c: c, seen: map[[32]byte]time.Time{}}
	r.c.Secret = ""
	return r, nil
}

// ServeHTTP implements http.Handler. A wrong secret or sender looks like a
// missing page.
func (h *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := sha256.Sum256([]byte(r.PathValue("secret")))
	okSecret := subtle.ConstantTimeCompare(got[:], h.secret[:]) == 1
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	addr, perr := netip.ParseAddr(host)
	if !okSecret || err != nil || perr != nil || !h.c.Allowed(addr.Unmap()) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	n, err := ParseNotification(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	change, ok := n.change(h.c.Plain)
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	change.At = h.c.Now()
	// Coolify resends after some failures. Only deployments have an identity
	// that tells a resend from a second occurrence.
	key := sha256.Sum256(body)
	if n.DeploymentUUID != "" && h.duplicate(key, change.At) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := h.c.Sink(r.Context(), change); err != nil {
		h.c.Logger.Error("coolify change not stored", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable) // Coolify retries
		return
	}
	if n.DeploymentUUID != "" {
		h.remember(key, change.At)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Receiver) duplicate(key [32]byte, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	at, ok := h.seen[key]
	return ok && now.Sub(at) < seenWindow
}

func (h *Receiver) remember(key [32]byte, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, at := range h.seen {
		if now.Sub(at) >= seenWindow || len(h.seen) >= maxSeen {
			delete(h.seen, k)
		}
	}
	h.seen[key] = now
}
