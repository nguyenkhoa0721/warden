// Package core holds the vocabulary shared by the hub and its agents.
package core

// Event kinds. The prefix groups related kinds; detection rules and the change
// timeline match on it.
const (
	EventLoginSucceeded = "login.succeeded"
	EventLoginFailed    = "login.failed"
	EventLoginEnded     = "login.ended"
	EventSudo           = "login.sudo"

	EventUserAdded          = "account.user_added"
	EventUserRemoved        = "account.user_removed"
	EventGroupMemberAdded   = "account.group_member_added"
	EventAuthorizedKeyAdded = "account.authorized_key_added"

	EventFileChanged = "file.changed"
	EventFileCreated = "file.created"
	EventFileDeleted = "file.deleted"

	EventJobAdded   = "job.added"
	EventJobChanged = "job.changed"
	EventJobRemoved = "job.removed"

	EventProcessSuspicious = "process.suspicious"
	EventProcessShell      = "process.unexpected_shell"
	EventMinerIndicator    = "process.miner_indicator"
	EventPortOpened        = "network.port_opened"
	EventKernelModule      = "kernel.module_loaded"

	EventContainerStarted    = "container.started"
	EventContainerStopped    = "container.stopped"
	EventContainerPrivileged = "container.privileged"

	EventTrapTouched = "trap.touched"

	EventPackagesUpdated = "change.packages_updated"
	EventServiceChanged  = "change.service"
	EventRebooted        = "change.rebooted"
	EventDeploy          = "change.deploy"
	EventFirewall        = "change.firewall"
	EventNote            = "change.note"

	EventIPBanned = "ban.added"

	EventAgentModuleFailed = "agent.module_failed"
	EventAgentSafeMode     = "agent.safe_mode"
	EventCommandRejected   = "agent.command_rejected"
	EventClockSkew         = "agent.clock_skew"
)

// Attribute keys used by more than one component.
const (
	AttrUser        = "user"
	AttrSourceIP    = "source_ip"
	AttrMethod      = "method"
	AttrFingerprint = "fingerprint"
	AttrCertKeyID   = "cert_key_id"
	AttrPID         = "pid"
	AttrStartTicks  = "start_ticks"
	AttrExecutable  = "exe"
	AttrCommand     = "command"
	AttrParent      = "parent"
	AttrContainerID = "container_id"
	AttrPath        = "path"
	AttrSHA256      = "sha256"
	AttrOldSHA256   = "old_sha256"
	AttrIndicator   = "indicator"
	AttrTrapID      = "trap_id"
	AttrTrapKind    = "trap_kind"
	AttrPort        = "port"
	AttrProtocol    = "protocol"
	AttrGroup       = "group"
	AttrPackageRun  = "package_run" // "true" when a package manager was active
)

// Limits that both sides enforce.
const (
	MaxAttributeBytes = 1024
	MaxAttributes     = 32
)
