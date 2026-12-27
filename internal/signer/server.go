package signer

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/time/rate"
	"google.golang.org/protobuf/proto"
)

// Request size limits.
const (
	// MaxApproveBody holds the base64 form of the largest approval.
	MaxApproveBody = 6 << 20
	maxBody        = 256 << 10
	maxCodeBody    = 4 << 10
)

// The paths of the socket API, shared with the client.
const (
	PathKeys           = "/v1/keys"
	PathPasskeys       = "/v1/passkeys"
	PathApprove        = "/v1/approve"
	PathSSH            = "/v1/ssh"
	PathChange         = "/v1/change"
	PathRegistration   = "/v1/registration/begin"
	PathSetupBegin     = "/v1/setup/begin"
	PathSetupFinish    = "/v1/setup/finish"
	PathRecoveryBegin  = "/v1/recovery/begin"
	PathRecoveryFinish = "/v1/recovery/finish"
)

// The message bodies of the socket API.
type (
	ApproveRequest struct {
		Payloads  [][]byte        `json:"payloads"`
		Assertion json.RawMessage `json:"assertion"`
	}
	ApproveResponse struct {
		Signed [][]byte `json:"signed"` // serialized SignedCommand
	}
	ChangeRequest struct {
		Change    Change          `json:"change"`
		Assertion json.RawMessage `json:"assertion"`
	}
	CodeRequest struct {
		Code string `json:"code"`
	}
	FinishRequest struct {
		Token        string          `json:"token"`
		Name         string          `json:"name,omitempty"`
		Registration json.RawMessage `json:"registration"`
	}
	PasskeysResponse struct {
		SetupNeeded bool      `json:"setup_needed"`
		Passkeys    []Passkey `json:"passkeys"`
	}
	// RegistrationRequest names who a new passkey is for, empty for a new user.
	RegistrationRequest struct {
		UserID string `json:"user_id,omitempty"`
	}
	ErrorResponse struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
)

// ErrorCodes maps each refusal to its name on the wire.
func ErrorCodes() map[string]error {
	return map[string]error{
		"invalid": ErrInvalid, "assertion": ErrAssertion, "forbidden": ErrForbidden, "replayed": ErrReplayed,
		"expired": ErrExpired, "setup": ErrSetup, "recovery": ErrRecovery, "ceremony": ErrCeremony,
		"registration": ErrRegistration, "last_owner": ErrLastOwner, "last_passkey": ErrLastPasskey, "not_found": ErrNotFound,
		"rate_limited": ErrRateLimited,
	}
}

// Handler serves the socket API. Callers are authenticated by the listener, see
// Listen.
func (s *Signer) Handler(log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathKeys, func(w http.ResponseWriter, _ *http.Request) { reply(w, log, s.PublicKeys(), nil) })
	mux.HandleFunc("GET "+PathPasskeys, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, log, PasskeysResponse{SetupNeeded: s.SetupNeeded(), Passkeys: s.Passkeys()}, nil)
	})
	post(mux, log, PathApprove, MaxApproveBody, func(r ApproveRequest) (any, error) {
		signed, err := s.Approve(r.Payloads, r.Assertion)
		if err != nil {
			return nil, err
		}
		res := ApproveResponse{}
		for _, c := range signed {
			b, err := proto.Marshal(c)
			if err != nil {
				return nil, err
			}
			res.Signed = append(res.Signed, b)
		}
		return res, nil
	})
	// The tunnel payload may be as large as any other command.
	post(mux, log, PathSSH, MaxApproveBody, func(r SSHRequest) (any, error) { return s.IssueSSHCertificate(r) })
	post(mux, log, PathChange, maxBody, func(r ChangeRequest) (any, error) { return s.ApplyChange(r.Change, r.Assertion) })
	post(mux, log, PathRegistration, maxCodeBody, func(r RegistrationRequest) (any, error) { return s.BeginRegistration(r.UserID) })
	post(mux, log, PathSetupBegin, maxCodeBody, func(r CodeRequest) (any, error) { return s.BeginSetup(r.Code) })
	post(mux, log, PathSetupFinish, maxBody, func(r FinishRequest) (any, error) {
		return s.FinishSetup(r.Token, r.Name, r.Registration)
	})
	post(mux, log, PathRecoveryBegin, maxCodeBody, func(r CodeRequest) (any, error) { return s.BeginRecovery(r.Code) })
	post(mux, log, PathRecoveryFinish, maxBody, func(r FinishRequest) (any, error) {
		return s.FinishRecovery(r.Token, r.Registration)
	})

	limit := rate.NewLimiter(20, 40)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Setup and recovery are how a locked out owner gets back in, and anyone
		// can make the hub call them. A shared bucket would let that traffic
		// shut the owner out; their work is bounded by the body limits, the
		// connection limit and, for wrong codes, Signer.refuse.
		switch r.URL.Path {
		case PathSetupBegin, PathSetupFinish, PathRecoveryBegin, PathRecoveryFinish:
		default:
			if !limit.Allow() {
				reply(w, log, nil, ErrRateLimited)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// Server wraps the handler with the timeouts of the socket API.
func (s *Signer) Server(log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           s.Handler(log),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

func post[T any](mux *http.ServeMux, log *slog.Logger, path string, limit int64, f func(T) (any, error)) {
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var req T
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
			reply(w, log, nil, ErrInvalid)
			return
		}
		res, err := f(req)
		reply(w, log, res, err)
	})
}

func reply(w http.ResponseWriter, log *slog.Logger, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		body := ErrorResponse{Code: "internal", Message: "The signer could not do this, see its log"}
		for code, known := range ErrorCodes() {
			if errors.Is(err, known) {
				body = ErrorResponse{Code: code, Message: err.Error()}
			}
		}
		if body.Code == "internal" {
			log.Error("signer request failed", "error", err)
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			log.Warn("signer request refused", "code", body.Code)
			w.WriteHeader(http.StatusBadRequest)
		}
		v = body
	}
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Warn("write signer response", "error", err)
	}
}
