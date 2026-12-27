package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
)

const (
	maxCeremonies    = 64
	ceremonyLifetime = 10 * time.Minute
)

// ceremony is what the hub remembers between the begin and finish of a setup or
// a recovery: the browser sends only the credential back.
type ceremony struct {
	recovery bool
	token    string
	name     string
	expires  time.Time
}

type ceremonies struct {
	mu sync.Mutex
	m  map[string]ceremony // by the base64url challenge
}

func (c *ceremonies) add(challenge []byte, v ceremony, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]ceremony{}
	}
	for k, old := range c.m {
		if !now.Before(old.expires) || len(c.m) >= maxCeremonies {
			delete(c.m, k)
		}
	}
	v.expires = now.Add(ceremonyLifetime)
	c.m[base64.RawURLEncoding.EncodeToString(challenge)] = v
}

func (c *ceremonies) take(challenge string, recovery bool, now time.Time) (ceremony, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[challenge]
	if !ok || v.recovery != recovery {
		return ceremony{}, false
	}
	delete(c.m, challenge)
	return v, now.Before(v.expires)
}

// clientChallenge reads which challenge a browser's response answers. Nothing
// is verified here.
func clientChallenge(credential []byte) string {
	var c struct {
		Response struct {
			ClientDataJSON string `json:"clientDataJSON"`
		} `json:"response"`
	}
	if json.Unmarshal(credential, &c) != nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Response.ClientDataJSON)
	if err != nil {
		return ""
	}
	var data struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return ""
	}
	return data.Challenge
}

type userView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) error {
	u, _ := auth.UserFrom(r.Context())
	return ok(w, struct {
		User userView `json:"user"`
		Hub  HubState `json:"hub"`
	}{userView{u.ID, u.Name, string(u.Role)}, s.cfg.Hub(r.Context())})
}

func (s *Server) setupNeeded(w http.ResponseWriter, r *http.Request) error {
	registry, err := s.cfg.Signer.Passkeys(r.Context())
	if err != nil {
		return refusal(ops.CodeUnavailable, "The warden-signer does not respond")
	}
	return ok(w, map[string]bool{"needed": registry.SetupNeeded})
}

// guess counts an attempt at a setup or recovery code.
func (s *Server) guess(r *http.Request) error {
	if !s.limits.codes.Allow(ipKey(info(r.Context()).ip)) {
		return ops.ErrRateLimited
	}
	return nil
}

func (s *Server) setupBegin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token string `json:"token"`
		Name  string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Token == "" || len(in.Token) > 200 || !validName(in.Name) {
		return ops.ErrInvalid
	}
	if err := s.guess(r); err != nil {
		return err
	}
	c, err := s.cfg.Signer.BeginSetup(r.Context(), in.Token)
	if err != nil {
		return err
	}
	options, err := s.cfg.Auth.CreationOptions(c.UserID, in.Name, c.Challenge, nil)
	if err != nil {
		return err
	}
	s.ceremonies.add(c.Challenge, ceremony{token: c.Token, name: in.Name}, s.limits.now())
	return ok(w, map[string]json.RawMessage{"creation_options": options})
}

type credentialBody struct {
	Credential json.RawMessage `json:"credential"`
}

func (s *Server) finishing(r *http.Request, recovery bool) (ceremony, []byte, error) {
	var in credentialBody
	if err := decode(r, &in); err != nil {
		return ceremony{}, nil, err
	}
	c, found := s.ceremonies.take(clientChallenge(in.Credential), recovery, s.limits.now())
	if !found {
		return ceremony{}, nil, refusal(ops.CodeInvalid, "Registration session has expired, start again")
	}
	return c, in.Credential, nil
}

func (s *Server) setupFinish(w http.ResponseWriter, r *http.Request) error {
	c, credential, err := s.finishing(r, false)
	if err != nil {
		return err
	}
	res, err := s.cfg.Signer.FinishSetup(r.Context(), c.token, c.name, credential)
	if err != nil {
		return err
	}
	if res.Passkey == nil {
		return refusal(ops.CodeUnavailable, "The warden-signer returned no passkey")
	}
	// The signer has registered the owner. Whatever fails now, the recovery
	// codes must still reach them: they are shown only here.
	s.record(r, SignInEvent{Kind: SignInSetup, UserID: res.Passkey.UserID, Name: c.name, Role: auth.RoleOwner})
	labels := map[string]string{base64.RawURLEncoding.EncodeToString(res.Passkey.CredentialID): c.name}
	if err := s.cfg.Directory.Refresh(r.Context(), labels); err != nil {
		s.log.Error("mirror the first owner", "error", err)
	} else if token, err := s.cfg.Auth.StartSession(r.Context(), res.Passkey.UserID, auth.Token(r)); err != nil {
		s.log.Error("sign in the first owner", "error", err)
	} else {
		auth.SetCookie(w, token)
	}
	return ok(w, map[string][]string{"recovery_codes": res.RecoveryCodes})
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	options, err := s.cfg.Auth.BeginLogin(ipKey(info(r.Context()).ip))
	if err != nil {
		return err
	}
	return ok(w, map[string]json.RawMessage{"assertion_options": options})
}

type assertionBody struct {
	Assertion json.RawMessage `json:"assertion"`
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) error {
	var in assertionBody
	if err := decode(r, &in); err != nil {
		return err
	}
	u, token, err := s.cfg.Auth.FinishLogin(r.Context(), ipKey(info(r.Context()).ip),
		in.Assertion, auth.Token(r))
	if err != nil {
		return err
	}
	info(r.Context()).userID = u.ID
	s.record(r, SignInEvent{Kind: SignInAccepted, UserID: u.ID, Name: u.Name, Role: u.Role})
	auth.SetCookie(w, token)
	return done(w)
}

func (s *Server) recoveryBegin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Code == "" || len(in.Code) > 200 {
		return ops.ErrInvalid
	}
	if err := s.guess(r); err != nil {
		return err
	}
	c, err := s.cfg.Signer.BeginRecovery(r.Context(), in.Code)
	if err != nil {
		return err
	}
	options, err := s.cfg.Auth.CreationOptions(c.UserID, c.Name, c.Challenge, nil)
	if err != nil {
		return err
	}
	s.ceremonies.add(c.Challenge, ceremony{recovery: true, token: c.Token, name: c.Name}, s.limits.now())
	return ok(w, map[string]json.RawMessage{"creation_options": options})
}

func (s *Server) recoveryFinish(w http.ResponseWriter, r *http.Request) error {
	c, credential, err := s.finishing(r, true)
	if err != nil {
		return err
	}
	key, err := s.cfg.Signer.FinishRecovery(r.Context(), c.token, credential)
	if err != nil {
		return err
	}
	used := SignInEvent{Kind: SignInRecovery, UserID: key.UserID, Name: c.name}
	s.record(r, used)
	// Whoever held the old passkeys is signed out.
	if s.cfg.Terminals != nil {
		s.cfg.Terminals.EndUser(key.UserID)
	}
	s.cfg.Stream.EndUser(key.UserID, nil)
	if err := s.cfg.Auth.LogoutUser(r.Context(), key.UserID); err != nil {
		return err
	}
	used.Kind, used.Reason = SignInSessionsRevoked, "recovery"
	s.record(r, used)
	if err := s.cfg.Directory.Refresh(r.Context(), map[string]string{
		base64.RawURLEncoding.EncodeToString(key.CredentialID): c.name}); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	token := auth.Token(r)
	if s.cfg.Terminals != nil {
		hash := sha256.Sum256([]byte(token))
		s.cfg.Terminals.EndSession(hash[:])
	}
	if err := s.cfg.Auth.Logout(r.Context(), token); err != nil {
		return err
	}
	u, _ := auth.UserFrom(r.Context())
	s.record(r, SignInEvent{Kind: SignInLogout, UserID: u.ID, Name: u.Name, Role: u.Role})
	auth.ClearCookie(w)
	return done(w)
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) error {
	users, err := s.cfg.Ops.Users(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, users)
}

func (s *Server) passkeys(w http.ResponseWriter, r *http.Request) error {
	keys, err := s.cfg.Directory.Passkeys(r.Context(), actor(r).ID)
	if err != nil {
		return err
	}
	return list(w, keys)
}

func validName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// passkeyBegin starts a registration that a passkey.add or user.add approval
// will carry to the signer.
func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	who := actor(r)
	if !validName(in.Name) || in.Role != "" && !auth.Role(in.Role).Allows(auth.RoleViewer) {
		return ops.ErrInvalid
	}
	if in.Role != "" && !auth.Role(who.Role).Allows(auth.RoleOwner) {
		return ops.ErrForbidden
	}
	if s.cfg.Hub(r.Context()).Standby {
		return ops.ErrStandby
	}
	userID, name := who.ID, who.Name
	var exclude [][]byte
	if in.Role != "" {
		// The signer names the new user.
		userID, name = "", in.Name
	} else {
		own, err := s.cfg.Directory.Passkeys(r.Context(), who.ID)
		if err != nil {
			return err
		}
		for _, k := range own {
			exclude = append(exclude, k.CredentialID)
		}
	}
	c, err := s.cfg.Signer.BeginRegistration(r.Context(), userID)
	if err != nil {
		return err
	}
	options, err := s.cfg.Auth.CreationOptions(c.UserID, name, c.Challenge, exclude)
	if err != nil {
		return err
	}
	return ok(w, struct {
		Options json.RawMessage `json:"creation_options"`
		Token   string          `json:"registration_token"`
	}{options, c.Token})
}
