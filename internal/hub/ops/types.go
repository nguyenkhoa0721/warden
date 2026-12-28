package ops

import (
	"context"
	"encoding/json"
	"time"

	"warden/internal/hub/alert"
	"warden/internal/hub/detect"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// The types below carry the field names of web/src/lib/types.ts.

// List is one page of results.
type List[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// Server is a row of the fleet.
type Server struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	GroupIDs      []string   `json:"group_ids"`
	PublicIPs     []string   `json:"public_ips"`
	PrivateIPs    []string   `json:"private_ips"`
	MeshIP        string     `json:"mesh_ip"`
	OS            string     `json:"os"`
	AgentVersion  string     `json:"agent_version"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	CPUPercent    float64    `json:"cpu_percent"`
	MemoryPercent float64    `json:"memory_percent"`
	DiskPercent   float64    `json:"disk_percent"`
	// FirewallMode "observe" means nothing is dropped there, bans included.
	FirewallMode string `json:"firewall_mode"`
	IsRelay      bool   `json:"is_relay"`
	IsController bool   `json:"is_controller"`
	TrapsEnabled bool   `json:"traps_enabled"`
	SafeMode     bool   `json:"safe_mode"`
	// UnconfirmedIPs are reported addresses that open no firewall yet.
	UnconfirmedIPs []string `json:"unconfirmed_ips"`
	BansEnforced   bool     `json:"bans_enforced"`
	// NotFollowing is set when the agent ignores this hub: it last accepted an
	// older leadership term. ReenrollNeeded adds that it was never given this
	// hub's keys, so only enrolling it again helps.
	NotFollowing   bool `json:"not_following,omitempty"`
	ReenrollNeeded bool `json:"reenroll_needed,omitempty"`
}

// ServerDetail is a server's page.
type ServerDetail struct {
	Server
	AppSecMode     string         `json:"appsec_mode"`
	PrivateNetwork string         `json:"private_network"`
	Host           map[string]any `json:"host,omitempty"`
	Interfaces     []Interface    `json:"interfaces,omitempty"`
	Modules        []Module       `json:"modules,omitempty"`
	ListeningPorts []gateway.Port `json:"listening_ports,omitempty"`
}

// Interface is one network interface.
type Interface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// Module is one agent module's state.
type Module struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Metrics is a server's charts.
type Metrics struct {
	ResolutionSeconds int                   `json:"resolution_seconds"`
	At                []time.Time           `json:"at"`
	Series            map[string][]*float64 `json:"series"`
	Changes           []Change              `json:"changes"`
}

// Container, Process, Login, FileEvent and Job are rows of the server tabs.
// Fields under Untrusted were written by the server.
type Container struct {
	ID          string            `json:"id"`
	Status      string            `json:"status"`
	CPUPercent  float64           `json:"cpu_percent"`
	MemoryBytes uint64            `json:"memory_bytes"`
	Restarts    uint32            `json:"restarts"`
	Frozen      bool              `json:"frozen"`
	Workload    string            `json:"workload"`
	Untrusted   map[string]string `json:"untrusted"`
}

// Process is one process.
type Process struct {
	PID         uint32            `json:"pid"`
	StartTicks  string            `json:"start_ticks"`
	CPUPercent  float64           `json:"cpu_percent"`
	MemoryBytes uint64            `json:"memory_bytes"`
	Untrusted   map[string]string `json:"untrusted"`
}

// Login is one login attempt.
type Login struct {
	ID        string            `json:"id"`
	At        time.Time         `json:"at"`
	Result    string            `json:"result"`
	Untrusted map[string]string `json:"untrusted"`
}

// FileEvent is one change to a watched file.
type FileEvent struct {
	ID        string            `json:"id"`
	At        time.Time         `json:"at"`
	Kind      string            `json:"kind"`
	Untrusted map[string]string `json:"untrusted"`
}

// Job is one scheduled job.
type Job struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Untrusted map[string]string `json:"untrusted"`
}

// AddedServer answers adding a server.
type AddedServer struct {
	ServerID       string    `json:"server_id"`
	InstallCommand string    `json:"install_command"` // holds the one-time token
	ExpiresAt      time.Time `json:"expires_at"`
}

// ServerPatch is what a person may edit on a server.
type ServerPatch struct {
	Name           *string   `json:"name,omitempty"`
	GroupIDs       *[]string `json:"group_ids,omitempty"`
	PrivateNetwork *string   `json:"private_network,omitempty"`
	IsController   *bool     `json:"is_controller,omitempty"`
	// ConfirmIPs are reported addresses a person says are the server's.
	ConfirmIPs []string `json:"confirm_ips,omitempty"`
}

// Group is a set of servers.
type Group struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	ServerIDs []string `json:"server_ids"`
}

// Incident is a correlated problem on one server.
type Incident struct {
	ID               string                  `json:"id"`
	Title            string                  `json:"title"`
	Severity         string                  `json:"severity"`
	Status           string                  `json:"status"`
	Score            int                     `json:"score"`
	ServerID         string                  `json:"server_id"`
	ServerName       string                  `json:"server_name"`
	OpenedAt         time.Time               `json:"opened_at"`
	UpdatedAt        time.Time               `json:"updated_at"`
	SuggestedActions []store.SuggestedAction `json:"suggested_actions"`
}

// Event is one thing a server or the hub reported.
type Event struct {
	ID        string            `json:"id"`
	At        time.Time         `json:"at"`
	Kind      string            `json:"kind"`
	Severity  string            `json:"severity"`
	ServerID  string            `json:"server_id"`
	Title     string            `json:"title"`
	Untrusted map[string]string `json:"untrusted,omitempty"`
}

// IncidentDetail is an incident with its timeline.
type IncidentDetail struct {
	Incident
	Timeline []Event `json:"timeline"`
}

// IncidentFilter selects incidents.
type IncidentFilter struct {
	Statuses []string
	Severity string
	ServerID string
}

// Change is one entry of the change timeline.
type Change struct {
	ID         string            `json:"id"`
	At         time.Time         `json:"at"`
	Kind       string            `json:"kind"`
	Title      string            `json:"title"`
	ServerID   string            `json:"server_id"`
	ServerName string            `json:"server_name"`
	Actor      string            `json:"actor"`
	Untrusted  map[string]string `json:"untrusted,omitempty"`
}

// ChangeQuery selects changes. With IncidentID the most relevant come first.
type ChangeQuery struct {
	ServerID   string
	Before     time.Time     // now when zero
	Window     time.Duration // one hour when zero
	IncidentID string
}

// Firewall is the policy and how each server follows it.
type Firewall struct {
	Version   int              `json:"version"`
	Rules     []policy.Rule    `json:"rules"`
	Protected []policy.Rule    `json:"protected"`
	Servers   []ServerFirewall `json:"servers"`
}

// ServerFirewall is one server's state.
type ServerFirewall struct {
	ServerID  string   `json:"server_id"`
	Mode      string   `json:"mode"`
	Revision  uint64   `json:"revision"`
	InSync    bool     `json:"in_sync"`
	Conflicts []string `json:"conflicts"`
	// ServerListOutdated says the ruleset in force protects other server
	// addresses from bans than the fleet now has.
	ServerListOutdated bool `json:"server_list_outdated"`
	// AdminListOutdated says the same of the administrator addresses.
	AdminListOutdated bool `json:"admin_list_outdated"`
}

// Preview is what a rule table would do.
type Preview struct {
	Changes    []policy.ServerDiff `json:"changes"`
	Warnings   []policy.Warning    `json:"warnings"`
	WouldBlock []Blocked           `json:"would_block"`
	// Observed is how long each server asked about has been watched.
	Observed []Observed `json:"observed"`
}

// Observed is how long a server has been watched.
type Observed struct {
	ServerID string `json:"server_id"`
	Seconds  int64  `json:"seconds"`
}

// Blocked is a connection that was, or would be, dropped.
type Blocked struct {
	ServerID    string    `json:"server_id"`
	Source      string    `json:"source"`
	Port        uint16    `json:"port"`
	Protocol    string    `json:"protocol,omitempty"`
	Connections uint64    `json:"connections"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// PolicyVersion is one saved rule table.
type PolicyVersion struct {
	Version   int           `json:"version"`
	CreatedAt time.Time     `json:"created_at"`
	Actor     string        `json:"actor"`
	Summary   string        `json:"summary"`
	Rules     []policy.Rule `json:"rules,omitempty"`
}

// PolicyHistory is the saved rule tables and, on the first page, the changes
// that were undone.
type PolicyHistory struct {
	Items      []PolicyVersion `json:"items"`
	NextCursor string          `json:"next_cursor,omitempty"`
	Attempts   []PolicyAttempt `json:"attempts"`
}

// PolicyAttempt is a firewall change that was rolled back or failed.
type PolicyAttempt struct {
	OperationID string    `json:"operation_id"`
	CreatedAt   time.Time `json:"created_at"`
	Actor       string    `json:"actor"`
	Summary     string    `json:"summary"`
	Status      string    `json:"status"` // "rolled_back" or "failed"
	UndoneBy    string    `json:"undone_by,omitempty"`
}

// Connections is the map of who talks to whom.
type Connections struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Node is a server on the map.
type Node struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	IsRelay bool   `json:"is_relay,omitempty"`
	Status  string `json:"status,omitempty"`
}

// Edge is a path between two servers.
type Edge struct {
	From      string  `json:"from"`
	To        string  `json:"to"`
	Path      string  `json:"path"`
	Route     string  `json:"route"`
	RelayID   string  `json:"relay_id,omitempty"`
	LatencyMS float64 `json:"latency_ms,omitempty"`
	Status    string  `json:"status"`
}

// Ban is a blocked source.
type Ban struct {
	ID        string    `json:"id"`
	CIDR      string    `json:"cidr"`
	Reason    string    `json:"reason"`
	Origin    string    `json:"origin"`
	ServerID  string    `json:"server_id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// The rest is set for an approved ban only, which servers take and drop
	// under a person's key alone. HeldByServerIDs confirmed it or, while it is
	// being removed, have not confirmed that they dropped it.
	Approved         bool     `json:"approved,omitempty"`
	Removing         bool     `json:"removing,omitempty"`
	HeldByServerIDs  []string `json:"held_by_server_ids,omitempty"`
	MissingServerIDs []string `json:"missing_server_ids,omitempty"`
}

// BanResult is a new ban and where it will not yet take effect.
type BanResult struct {
	Ban
	// ObservingServerIDs only record what they would have dropped.
	ObservingServerIDs []string `json:"observing_server_ids,omitempty"`
}

// PrepareRequest is an intent: the browser never sends a command.
type PrepareRequest struct {
	Action string          `json:"action"`
	Params json.RawMessage `json:"params"`
	Reason string          `json:"reason"`
}

// Approval is what a person is asked to confirm with a passkey.
type Approval struct {
	ID               string              `json:"id"`
	Action           string              `json:"action"`
	ExpiresAt        time.Time           `json:"expires_at"`
	Summary          string              `json:"summary"`
	Changes          []policy.ServerDiff `json:"changes"`
	Warnings         []policy.Warning    `json:"warnings"`
	AssertionOptions json.RawMessage     `json:"assertion_options"`
}

// ApprovalResult answers a completed approval.
type ApprovalResult struct {
	OperationID   string   `json:"operation_id"`
	TerminalID    string   `json:"terminal_id,omitempty"`
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// Operation is the progress of an approved change.
type Operation struct {
	ID        string            `json:"id"`
	Status    string            `json:"status"`
	Servers   []OperationServer `json:"servers"`
	ConfirmBy *time.Time        `json:"confirm_by,omitempty"`
}

// OperationServer is one server's part.
type OperationServer struct {
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name,omitempty"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
}

// Proposal is a change an AI asked for.
type Proposal struct {
	ID         string    `json:"id"`
	Action     string    `json:"action"`
	Summary    string    `json:"summary"`
	Reason     string    `json:"reason"` // written by the AI: untrusted
	Risk       string    `json:"risk"`
	ClientName string    `json:"client_name"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Status     string    `json:"status"`
	// Manual proposals have no command: a person carries them out and says so.
	Manual bool `json:"manual"`
}

// AIClient is a registered AI client.
type AIClient struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Level      string     `json:"level"`
	Tools      []string   `json:"tools"`
	ServerIDs  []string   `json:"server_ids"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Enabled    bool       `json:"enabled"`
}

// AICall is one tool call an AI client made.
type AICall struct {
	ID         string            `json:"id"`
	At         time.Time         `json:"at"`
	ClientName string            `json:"client_name"`
	Tool       string            `json:"tool"`
	Status     string            `json:"status"`
	Untrusted  map[string]string `json:"untrusted,omitempty"`
}

// Readiness is the health of the protection itself.
type Readiness struct {
	Items []detect.Item `json:"items"`
	Hub   HubHealth     `json:"hub"`
}

// HubHealth is the hubs' own state.
type HubHealth struct {
	// ReplicationConfigured says core.db is replicated, as the hub's own files
	// set it up.
	ReplicationConfigured bool       `json:"replication_configured"`
	PeerConfigured        bool       `json:"peer_configured"`
	ReplicationLagSeconds *float64   `json:"replication_lag_seconds,omitempty"`
	StandbySeenAt         *time.Time `json:"standby_seen_at,omitempty"`
	LastRestoreTestAt     *time.Time `json:"last_restore_test_at,omitempty"`
}

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Overview is the front page.
type Overview struct {
	Servers          ServerCounts `json:"servers"`
	OpenIncidents    []Incident   `json:"open_incidents"`
	PendingProposals int          `json:"pending_proposals"`
	Bans24h          int          `json:"bans_24h"`
	Attention        []Attention  `json:"attention"`
}

// ServerCounts summarises the fleet.
type ServerCounts struct {
	Total    int `json:"total"`
	Online   int `json:"online"`
	Offline  int `json:"offline"`
	Isolated int `json:"isolated"`
}

// Attention is something a person should look at.
type Attention struct {
	Level string `json:"level"`
	Text  string `json:"text"`
	Href  string `json:"href"`
}

// Probe is a check run from the hub.
type Probe struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Kind          string     `json:"kind"`
	Address       string     `json:"address"`
	LastStatus    string     `json:"last_status"`
	LastError     string     `json:"last_error"`
	LatencyMS     int64      `json:"latency_ms"`
	CertExpiresAt *time.Time `json:"cert_expires_at,omitempty"`
	CheckedAt     *time.Time `json:"checked_at,omitempty"`
}

// DefenceState says whether the chosen Cloudflare zones are under attack mode.
type DefenceState struct {
	Active bool       `json:"active"`
	Until  *time.Time `json:"until,omitempty"`
	Zones  []string   `json:"zones"`
}

// AlertStatus is the health of one alert channel.
type AlertStatus struct {
	Channel    string     `json:"channel"`
	OK         bool       `json:"ok"`
	LastSentAt *time.Time `json:"last_sent_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	LastTestAt *time.Time `json:"last_test_at,omitempty"`
}

// Replication is the hubs' replication as the hub process sees it.
type Replication interface {
	Health() (lag *time.Duration, standbySeenAt time.Time)
}

// Prober runs checks; *probe.Prober satisfies it through the hub's wiring,
// which also stores the results.
type Prober interface {
	// Allowed refuses a target the hub must not connect to.
	Allowed(kind, address string) error
}

// Defence is the under-attack switch; *cloudflare.UnderAttack satisfies it
// through the hub's wiring, which knows the chosen zones.
type Defence interface {
	State() DefenceState
	Set(ctx context.Context, enabled bool, d time.Duration) error
}

// Alerts is the alert delivery; *alert.Dispatcher satisfies it.
type Alerts interface {
	Status() []alert.ChannelStatus
	Test(ctx context.Context) []alert.Result
}

// RestoreTest restores the backup on demand.
type RestoreTest interface {
	Once(ctx context.Context) error
	LastSuccess() time.Time
}
