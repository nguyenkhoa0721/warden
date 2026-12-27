package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
	"warden/internal/signer"
)

// The things that happen at the door; each is the action of its audit entry.
const (
	SignInSetup           = "auth.setup"
	SignInAccepted        = "auth.login"
	SignInRefused         = "auth.login_refused"
	SignInLogout          = "auth.logout"
	SignInRecovery        = "auth.recovery"
	SignInStepUpRefused   = "auth.step_up_refused"
	SignInSessionsRevoked = "auth.sessions_revoked"
)

// SignInEvent is one of them. It never carries a code, a credential or a token.
type SignInEvent struct {
	Kind         string
	UserID, Name string // empty when nobody is known
	Role         auth.Role
	Address      netip.Addr
	Reason       string // one of a fixed set of words
}

// SignIns records them. It returns nothing: a sign-in is not refused because
// it could not be written down.
type SignIns interface {
	SignIn(ctx context.Context, e SignInEvent)
}

type noSignIns struct{}

func (noSignIns) SignIn(context.Context, SignInEvent) {}

// record tells of an event of the request's address.
func (s *Server) record(r *http.Request, e SignInEvent) {
	e.Address = info(r.Context()).ip
	s.cfg.SignIns.SignIn(r.Context(), e)
}

// refusedReason names why an attempt to get in was turned away; "" when err is
// not a refusal.
func refusedReason(err error) string {
	switch {
	case errors.Is(err, auth.ErrLogin):
		return "passkey"
	case errors.Is(err, signer.ErrSetup):
		return "setup code"
	case errors.Is(err, signer.ErrRecovery):
		return "recovery code"
	case errors.Is(err, signer.ErrCeremony), errors.Is(err, signer.ErrRegistration):
		return "registration"
	case errors.Is(err, auth.ErrRateLimited), errors.Is(err, signer.ErrRateLimited), errors.Is(err, ops.ErrRateLimited):
		return "rate limit"
	}
	return ""
}

// watched records the refusals of a handler that lets people in.
func watched(h func(*Server, http.ResponseWriter, *http.Request) error) func(*Server, http.ResponseWriter, *http.Request) error {
	return func(s *Server, w http.ResponseWriter, r *http.Request) error {
		err := h(s, w, r)
		if reason := refusedReason(err); reason != "" {
			s.record(r, SignInEvent{Kind: SignInRefused, Reason: reason})
		}
		return err
	}
}
