// Package api is the HTTP interface of the hub for the web UI, as docs/api.md
// describes it. Handlers decode strictly, call ops and encode; every rule
// about what may be done lives in ops, auth and warden-signer.
package api

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
	"warden/internal/signer"
)

// Signer is what the API asks of warden-signer for setup, recovery and new
// passkeys; *client.Client satisfies it.
type Signer interface {
	Passkeys(ctx context.Context) (signer.PasskeysResponse, error)
	BeginRegistration(ctx context.Context, userID string) (signer.Ceremony, error)
	BeginSetup(ctx context.Context, code string) (signer.Ceremony, error)
	FinishSetup(ctx context.Context, token, name string, registration []byte) (*signer.ChangeResult, error)
	BeginRecovery(ctx context.Context, code string) (signer.Ceremony, error)
	FinishRecovery(ctx context.Context, token string, registration []byte) (*signer.Passkey, error)
}

// Passkey is one of a person's passkeys as the settings page lists it.
type Passkey struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CredentialID []byte     `json:"-"`
}

// Directory is the hub's copy of the signer's registry.
type Directory interface {
	// Refresh mirrors the registry now. labels names new passkeys, keyed by
	// base64url credential ID.
	Refresh(ctx context.Context, labels map[string]string) error
	// Passkeys lists one user's passkeys.
	Passkeys(ctx context.Context, userID string) ([]Passkey, error)
}

// Terminals serves the terminal WebSocket; *terminal.Manager satisfies it.
type Terminals interface {
	Serve(w http.ResponseWriter, r *http.Request, actor ops.Actor, tokenHash []byte) error
	EndSession(tokenHash []byte)
	EndUser(userID string)
}

// HubState is what GET /session says about this hub.
type HubState struct {
	Standby bool   `json:"standby"`
	Version string `json:"version"`
	Term    uint64 `json:"term"`
}

// Config configures a Server.
type Config struct {
	Ops       *ops.Service
	Auth      *auth.Authenticator
	Signer    Signer
	Directory Directory
	// Hub reports the role of this hub. It must fail closed: standby on doubt.
	Hub func(ctx context.Context) HubState
	// Alive reports whether a session still stands, without prolonging it.
	Alive func(ctx context.Context, tokenHash []byte) bool

	// Origin is this hub's own, "https://host[:port]".
	Origin string
	// ExtraHosts are further Host header values to accept.
	ExtraHosts []string
	// TrustedProxies are the only peers whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix

	// EnrollAddr completes the install command; empty when agents can derive
	// it from the hub's address.
	EnrollAddr string
	// Releases holds the install script and the agent release; nil serves none.
	Releases fs.FS

	Stream    *Broker
	Terminals Terminals
	Coolify   http.Handler // POST /api/v1/hooks/coolify/{secret}; optional
	Deploys   http.Handler // POST /api/v1/hooks/deploy/{secret}; optional
	MCP       http.Handler // /mcp and its OAuth paths; optional
	UI        http.Handler // everything else; optional

	// SettingsChanged and Prepared are told of a stored settings change and of
	// a prepared approval.
	SettingsChanged func(ctx context.Context)
	// AIChanged is told of an AI client that was changed or removed, and of
	// all of them with "".
	AIChanged func(clientID string)
	Prepared  func()

	// SignIns is told of sign-ins, refusals and ended sessions; optional.
	SignIns SignIns

	// Limits bounds request rates. Nil makes the default one; a hub that
	// replaces its Server keeps one.
	Limits *Limits

	Log *slog.Logger
}

// Server answers the browser. It is safe for concurrent use.
type Server struct {
	cfg        Config
	log        *slog.Logger
	hosts      map[string]bool
	mux        *http.ServeMux
	limits     *Limits
	ceremonies ceremonies
}

// Access is who may call a route.
type Access int

// Levels of access.
const (
	Public   Access = iota // no session
	External               // no session and no CSRF check: authenticated by its own secret
	Viewer
	Operator
	Owner
)

// Route is one endpoint of the API.
type Route struct {
	Method string
	Path   string // below /api/v1, as a ServeMux pattern
	Access Access
}

type route struct {
	Route
	handle func(*Server, http.ResponseWriter, *http.Request) error
	// long routes set their own deadlines.
	long bool
	body int64
}

const (
	basePath    = "/api/v1"
	smallBody   = 64 << 10
	largeBody   = 512 << 10
	mcpBody     = 1 << 20
	callTimeout = 60 * time.Second
)

func get(path string, a Access, h func(*Server, http.ResponseWriter, *http.Request) error) route {
	return route{Route: Route{"GET", path, a}, handle: h, body: smallBody}
}

func post(path string, a Access, h func(*Server, http.ResponseWriter, *http.Request) error) route {
	return route{Route: Route{"POST", path, a}, handle: h, body: smallBody}
}

func with(method string, r route) route { r.Method = method; return r }

func large(r route) route { r.body = largeBody; return r }

func long(r route) route { r.long = true; return r }

func routeTable() []route {
	return []route{
		get("/session", Viewer, (*Server).session),
		get("/setup", Public, (*Server).setupNeeded),
		post("/setup/begin", Public, watched((*Server).setupBegin)),
		post("/setup/finish", Public, watched((*Server).setupFinish)),
		post("/login/begin", Public, watched((*Server).loginBegin)),
		post("/login/finish", Public, watched((*Server).loginFinish)),
		post("/login/recovery/begin", Public, watched((*Server).recoveryBegin)),
		post("/login/recovery/finish", Public, watched((*Server).recoveryFinish)),
		post("/logout", Viewer, (*Server).logout),
		get("/users", Owner, (*Server).users),
		get("/passkeys", Viewer, (*Server).passkeys),
		post("/passkeys/begin", Viewer, (*Server).passkeyBegin),

		large(post("/approvals", Viewer, (*Server).prepareApproval)),
		large(post("/approvals/{id}/complete", Viewer, (*Server).completeApproval)),
		get("/operations", Viewer, (*Server).operations),
		get("/operations/{id}", Viewer, (*Server).operation),
		post("/operations/{id}/confirm", Operator, (*Server).confirmOperation),
		post("/operations/{id}/rollback", Operator, (*Server).rollbackOperation),

		get("/overview", Viewer, (*Server).overview),
		get("/servers", Viewer, (*Server).servers),
		post("/servers", Operator, (*Server).addServer),
		get("/servers/{id}", Viewer, (*Server).server),
		with("PATCH", post("/servers/{id}", Operator, (*Server).updateServer)),
		with("DELETE", post("/servers/{id}", Operator, (*Server).deleteServer)),
		get("/servers/{id}/metrics", Viewer, (*Server).metrics),
		get("/servers/{id}/containers", Viewer, (*Server).containers),
		get("/servers/{id}/processes", Viewer, (*Server).processes),
		get("/servers/{id}/logins", Viewer, (*Server).logins),
		get("/servers/{id}/files", Viewer, (*Server).files),
		get("/servers/{id}/jobs", Viewer, (*Server).jobs),
		get("/servers/{id}/checks/{name}", Viewer, (*Server).check),
		post("/servers/{id}/checks/{name}", Operator, (*Server).startCheck),
		get("/groups", Viewer, (*Server).groups),
		post("/groups", Operator, (*Server).addGroup),
		with("PATCH", post("/groups/{id}", Operator, (*Server).updateGroup)),
		with("DELETE", post("/groups/{id}", Operator, (*Server).deleteGroup)),

		get("/incidents", Viewer, (*Server).incidents),
		get("/incidents/{id}", Viewer, (*Server).incident),
		post("/incidents/{id}/acknowledge", Operator, (*Server).acknowledge),
		post("/incidents/{id}/close", Operator, (*Server).closeIncident),
		post("/incidents/{id}/reopen", Operator, (*Server).reopenIncident),
		post("/events/{id}/mine", Operator, (*Server).markMine),
		get("/changes", Viewer, (*Server).changes),
		post("/changes", Operator, (*Server).addNote),

		get("/firewall", Viewer, (*Server).firewall),
		large(post("/firewall/preview", Viewer, (*Server).preview)),
		get("/firewall/versions", Viewer, (*Server).policyVersions),
		get("/firewall/versions/{n}", Viewer, (*Server).policyVersion),
		get("/firewall/suggestions", Viewer, (*Server).suggestions),
		post("/firewall/suggestions/{id}/dismiss", Operator, (*Server).dismissSuggestion),
		get("/firewall/blocked", Viewer, (*Server).blocked),
		get("/connections", Viewer, (*Server).connections),
		post("/connections/test", Operator, (*Server).testConnection),
		get("/connections/explain", Viewer, (*Server).explain),
		get("/bans", Viewer, (*Server).bans),
		post("/bans", Operator, (*Server).addBan),
		with("DELETE", post("/bans/{id}", Operator, (*Server).removeBan)),
		get("/allowlist", Viewer, (*Server).allowlist),

		get("/proposals", Viewer, (*Server).proposals),
		post("/proposals/{id}/reject", Operator, (*Server).rejectProposal),
		post("/proposals/{id}/done", Operator, (*Server).completeProposal),
		get("/ai/clients", Owner, (*Server).aiClients),
		post("/ai/clients", Owner, (*Server).addAIClient),
		with("PATCH", post("/ai/clients/{id}", Owner, (*Server).updateAIClient)),
		with("DELETE", post("/ai/clients/{id}", Owner, (*Server).deleteAIClient)),
		get("/ai/calls", Viewer, (*Server).aiCalls),
		post("/ai/disable-all", Operator, (*Server).disableAI),

		get("/readiness", Viewer, (*Server).readiness),
		post("/readiness/restore-test", Operator, (*Server).restoreTest),
		get("/probes", Viewer, (*Server).probes),
		post("/probes", Operator, (*Server).addProbe),
		with("DELETE", post("/probes/{id}", Operator, (*Server).deleteProbe)),
		get("/defence", Viewer, (*Server).defence),
		post("/defence", Operator, (*Server).setDefence),
		get("/alerts/status", Viewer, (*Server).alertStatus),
		get("/audit", Owner, (*Server).audit),
		get("/terminal-recordings", Owner, (*Server).recordings),
		get("/terminal-recordings/{id}", Owner, (*Server).recording),
		get("/settings", Owner, (*Server).settings),
		with("PUT", large(post("/settings", Owner, (*Server).setSettings))),
		post("/settings/alerts/test", Owner, (*Server).testAlerts),

		long(get("/terminal/{id}", Operator, (*Server).terminal)),
		long(get("/stream", Viewer, (*Server).stream)),
		large(post("/hooks/coolify/{secret}", External, (*Server).coolify)),
		large(post("/hooks/deploy/{secret}", External, (*Server).deployHook)),
	}
}

var mcpPaths = []string{"/mcp", "/oauth/token", "/.well-known/oauth-protected-resource",
	"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"}

// Routes lists every endpoint with who may call it.
func Routes() []Route {
	routes := routeTable()
	out := make([]Route, len(routes))
	for i, r := range routes {
		out[i] = r.Route
	}
	return out
}

// New returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Ops == nil || cfg.Auth == nil || cfg.Signer == nil || cfg.Directory == nil || cfg.Hub == nil ||
		cfg.Alive == nil || cfg.Stream == nil {
		return nil, errors.New("api: ops, auth, signer, directory, hub, session check and stream are required")
	}
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || cfg.Origin != "https://"+origin.Host {
		return nil, errors.New("api: the origin must be https://host without a path")
	}
	if cfg.SignIns == nil {
		cfg.SignIns = noSignIns{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Limits == nil {
		cfg.Limits = NewLimits(LimitOptions{})
	}
	s := &Server{cfg: cfg, log: cfg.Log, limits: cfg.Limits, hosts: map[string]bool{}, mux: http.NewServeMux()}
	// A browser leaves the default port out of Host; other clients may not.
	hosts := append([]string{origin.Host}, cfg.ExtraHosts...)
	if origin.Port() == "" {
		hosts = append(hosts, origin.Host+":443")
	}
	for _, h := range hosts {
		s.hosts[strings.ToLower(h)] = true
	}
	for _, r := range routeTable() {
		s.mux.Handle(r.Method+" "+basePath+r.Path, s.guard(r))
	}
	s.mux.Handle(basePath+"/", http.HandlerFunc(s.noRoute))
	s.mux.Handle("GET /install.sh", s.public(s.installScript))
	s.mux.Handle("GET /release/{name}", s.public(s.releaseFile))
	if cfg.MCP != nil {
		for _, p := range mcpPaths {
			s.mux.Handle(p, s.mcp(cfg.MCP))
		}
	}
	if cfg.UI != nil {
		s.mux.Handle("/", cfg.UI)
	}
	return s, nil
}

func (s *Server) noRoute(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, ops.CodeNotFound, ops.ErrNotFound.Message)
}
