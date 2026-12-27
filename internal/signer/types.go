package signer

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Role is what a passkey may approve.
type Role string

// Roles, weakest first.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleOwner    Role = "owner"
)

func (r Role) valid() bool { return r == RoleViewer || r == RoleOperator || r == RoleOwner }

// Reasons the signer refuses a request.
var (
	ErrInvalid        = errors.New("signer: invalid request")
	ErrAssertion      = errors.New("signer: passkey assertion refused")
	ErrForbidden      = errors.New("signer: this passkey may not approve that")
	ErrReplayed       = errors.New("signer: approval already used")
	ErrExpired        = errors.New("signer: outside its validity period")
	ErrSetup          = errors.New("signer: setup is not possible with that code")
	ErrRecovery       = errors.New("signer: recovery code refused")
	ErrCeremony       = errors.New("signer: registration was not started here or has expired")
	ErrRegistration   = errors.New("signer: passkey registration refused")
	ErrLastOwner      = errors.New("signer: the last owner cannot be removed")
	ErrLastPasskey    = errors.New("signer: you cannot remove your own last passkey")
	ErrNotFound       = errors.New("signer: no such user or passkey")
	ErrRateLimited    = errors.New("signer: too many requests")
	ErrNotInitialized = errors.New("signer: not initialized")
)

// Passkey is a registered credential. It holds no secret.
type Passkey struct {
	UserID         string    `json:"user_id"`
	Name           string    `json:"name"`
	Role           Role      `json:"role"`
	CredentialID   []byte    `json:"credential_id"`
	PublicKey      []byte    `json:"public_key"` // COSE
	SignCount      uint32    `json:"sign_count"`
	BackupEligible bool      `json:"backup_eligible"`
	BackupState    bool      `json:"backup_state"`
	AddedAt        time.Time `json:"added_at"`
}

// PublicKeys is what agents and servers must be told to trust.
type PublicKeys struct {
	ApprovalKeyID   string `json:"approval_key_id"`
	ApprovalKey     []byte `json:"approval_key"`      // Ed25519
	SSHCAAuthorized string `json:"ssh_ca_authorized"` // authorized_keys line
}

// SSHRequest asks for a terminal certificate. One assertion covers it and, when
// present, the command that opens the tunnel the session will use.
type SSHRequest struct {
	TerminalID string    `json:"terminal_id"`
	ServerID   string    `json:"server_id"`
	Principal  string    `json:"principal"`  // user name; the certificate binds it to ServerID
	PublicKey  []byte    `json:"public_key"` // SSH wire format
	ExpiresAt  time.Time `json:"expires_at"` // of the approval, not the certificate
	// TunnelPayload is an optional serialized OpenSshTunnel command for the
	// same server, with the terminal ID as its tunnel ID.
	TunnelPayload []byte          `json:"tunnel_payload,omitempty"`
	Assertion     json.RawMessage `json:"assertion,omitempty"`
}

// SSHResult is an issued certificate.
type SSHResult struct {
	Certificate []byte `json:"certificate"` // authorized_keys format
	// Tunnel is the serialized SignedCommand for TunnelPayload.
	Tunnel []byte `json:"tunnel,omitempty"`
}

// ChangeKind names a change to the passkey registry.
type ChangeKind string

// The changes to the registry. Owners may approve any of them; others only
// AddPasskey and RemovePasskey for themselves.
const (
	AddPasskey    ChangeKind = "add_passkey"
	RemovePasskey ChangeKind = "remove_passkey"
	RemoveUser    ChangeKind = "remove_user"
	SetRole       ChangeKind = "set_role"
	// NewRecoveryCodes replaces an owner's recovery codes.
	NewRecoveryCodes ChangeKind = "new_recovery_codes"
)

// Change is one change to the registry. The assertion covers every field. A
// person who is not an owner sets UserID and Role to their own, also when
// removing a passkey, and Name to their own when adding one.
type Change struct {
	Kind         ChangeKind `json:"kind"`
	UserID       string     `json:"user_id,omitempty"`
	Name         string     `json:"name,omitempty"`
	Role         Role       `json:"role,omitempty"`
	CredentialID []byte     `json:"credential_id,omitempty"`
	// Registration is the browser's response for AddPasskey, to the challenge
	// identified by RegistrationToken.
	Registration      json.RawMessage `json:"registration,omitempty"`
	RegistrationToken string          `json:"registration_token,omitempty"`
	ExpiresAt         time.Time       `json:"expires_at"`
}

// ChangeResult is what a change produced.
type ChangeResult struct {
	Passkey       *Passkey `json:"passkey,omitempty"`
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

const tokenSeparator = "."

// TokenUser returns the user a registration token from BeginRegistration is
// for, or "". The signer itself trusts only what it remembers about the token.
func TokenUser(token string) string {
	user, _, found := strings.Cut(token, tokenSeparator)
	if !found {
		return ""
	}
	return user
}

// Ceremony is a registration the signer is waiting for.
type Ceremony struct {
	Token     string `json:"token"`
	Challenge []byte `json:"challenge"`
	UserID    string `json:"user_id,omitempty"`
	Name      string `json:"name,omitempty"`
}
