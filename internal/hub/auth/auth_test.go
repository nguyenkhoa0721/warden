package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/signer/authtest"
)

const (
	rpID    = "warden.example.com"
	originA = "https://a.warden.example.com"
	originB = "https://b.warden.example.com"
)

type store struct {
	users    map[string]auth.User
	keys     map[string][]auth.Passkey
	sessions map[string]auth.Session
}

func (s *store) User(_ context.Context, id string) (auth.User, error) {
	u, ok := s.users[id]
	if !ok {
		return u, auth.ErrNotFound
	}
	return u, nil
}

func (s *store) Passkeys(_ context.Context, id string) ([]auth.Passkey, error) {
	return s.keys[id], nil
}

func (s *store) UsedPasskey(_ context.Context, id string, _ []byte, old, count uint32, _ bool) error {
	if s.keys[id][0].SignCount != old {
		return errors.New("conflict")
	}
	s.keys[id][0].SignCount = count
	return nil
}

func (s *store) CreateSession(_ context.Context, v auth.Session) error {
	s.sessions[string(v.TokenHash)] = v
	return nil
}

func (s *store) Session(_ context.Context, h []byte) (auth.Session, error) {
	v, ok := s.sessions[string(h)]
	if !ok {
		return v, auth.ErrNotFound
	}
	return v, nil
}

func (s *store) TouchSession(_ context.Context, h []byte, at time.Time) error {
	v := s.sessions[string(h)]
	v.LastSeenAt = at
	s.sessions[string(h)] = v
	return nil
}

func (s *store) DeleteSession(_ context.Context, h []byte) error {
	delete(s.sessions, string(h))
	return nil
}

func (s *store) DeleteUserSessions(_ context.Context, id string) error {
	for k, v := range s.sessions {
		if v.UserID == id {
			delete(s.sessions, k)
		}
	}
	return nil
}

type env struct {
	now   time.Time
	store *store
	a     *auth.Authenticator
	key   *authtest.Authenticator
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), key: authtest.New(rpID, originA)}
	e.key.UserHandle = []byte("u1")
	e.key.Counter = 1
	e.store = &store{
		users:    map[string]auth.User{"u1": {ID: "u1", Name: "An", Role: auth.RoleOperator}},
		keys:     map[string][]auth.Passkey{"u1": {{CredentialID: e.key.ID, PublicKey: e.key.PublicKey(), SignCount: 1}}},
		sessions: map[string]auth.Session{},
	}
	var err error
	e.a, err = auth.New(auth.Config{
		RPID: rpID, Origins: []string{originA, originB}, Origin: originA,
		Users: e.store, Sessions: e.store, Now: func() time.Time { return e.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) challenge(t *testing.T, ip string) []byte {
	t.Helper()
	raw, err := e.a.BeginLogin(ip)
	if err != nil {
		t.Fatal(err)
	}
	var options struct {
		Challenge        string `json:"challenge"`
		RPID             string `json:"rpId"`
		UserVerification string `json:"userVerification"`
		Allow            []any  `json:"allowCredentials"`
	}
	if err := json.Unmarshal(raw, &options); err != nil {
		t.Fatal(err)
	}
	if options.RPID != rpID || options.UserVerification != "required" || len(options.Allow) != 0 {
		t.Fatalf("%s", raw)
	}
	c, err := base64.RawURLEncoding.DecodeString(options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoginRotatesTheSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u, first, err := e.a.FinishLogin(ctx, "192.0.2.1:5", e.key.Assert(e.challenge(t, "192.0.2.1")), "")
	if err != nil || u.ID != "u1" {
		t.Fatal(u, err)
	}
	e.key.Origin = originB // the other hub's pages share the passkey
	_, second, err := e.a.FinishLogin(ctx, "192.0.2.1", e.key.Assert(e.challenge(t, "192.0.2.1")), first)
	if err != nil || second == first {
		t.Fatal(err)
	}
	if _, err := e.a.Authenticate(ctx, first); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("old session: %v", err)
	}
	if _, err := e.a.Authenticate(ctx, second); err != nil {
		t.Fatal(err)
	}
	for hash := range e.store.sessions {
		if hash == second || len(hash) != 32 {
			t.Fatal("token stored in the clear")
		}
	}
}

func TestLoginRefusals(t *testing.T) {
	ctx := context.Background()
	tests := map[string]func(*env, *authtest.Authenticator){
		"wrong origin": func(_ *env, k *authtest.Authenticator) { k.Origin = "https://c.warden.example.com" },
		"wrong rp id":  func(_ *env, k *authtest.Authenticator) { k.RPID = "example.com" },
		"no user verification": func(_ *env, k *authtest.Authenticator) {
			k.Flags = authtest.FlagUserPresent
		},
		"unknown user":       func(_ *env, k *authtest.Authenticator) { k.UserHandle = []byte("nobody") },
		"no user handle":     func(_ *env, k *authtest.Authenticator) { k.UserHandle = nil },
		"unknown credential": func(_ *env, k *authtest.Authenticator) { k.ID = []byte("other") },
		"disabled user": func(e *env, _ *authtest.Authenticator) {
			e.store.users["u1"] = auth.User{ID: "u1", Role: auth.RoleOwner, Disabled: true}
		},
		"counter went back": func(e *env, _ *authtest.Authenticator) { e.store.keys["u1"][0].SignCount = 50 },
		"another key": func(e *env, k *authtest.Authenticator) {
			e.store.keys["u1"][0].PublicKey = authtest.New(rpID, originA).PublicKey()
		},
	}
	for name, edit := range tests {
		e := newEnv(t)
		k := *e.key
		edit(e, &k)
		_, token, err := e.a.FinishLogin(ctx, "192.0.2.1", k.Assert(e.challenge(t, "192.0.2.1")), "")
		// Every refusal reads the same: nothing says whether the user exists.
		if err != auth.ErrLogin || token != "" || len(e.store.sessions) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}

	e := newEnv(t)
	response := e.key.Assert(e.challenge(t, "192.0.2.1"))
	if _, _, err := e.a.FinishLogin(ctx, "192.0.2.1", response, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.a.FinishLogin(ctx, "192.0.2.1", response, ""); err != auth.ErrLogin {
		t.Errorf("replayed assertion: %v", err)
	}
	late := e.key.Assert(e.challenge(t, "192.0.2.1"))
	e.now = e.now.Add(5 * time.Minute)
	if _, _, err := e.a.FinishLogin(ctx, "192.0.2.1", late, ""); err != auth.ErrLogin {
		t.Errorf("late: %v", err)
	}
	if _, _, err := e.a.FinishLogin(ctx, "192.0.2.1", e.key.Assert([]byte("a challenge of my own, not yours")), ""); err != auth.ErrLogin {
		t.Errorf("own challenge: %v", err)
	}
}

func TestSessionExpiry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	start := e.now
	token, err := e.a.StartSession(ctx, "u1", "")
	if err != nil {
		t.Fatal(err)
	}
	for e.now = start; e.now.Before(start.Add(12 * time.Hour)); e.now = e.now.Add(59 * time.Minute) {
		if _, err := e.a.Authenticate(ctx, token); err != nil {
			t.Fatalf("after %v: %v", e.now.Sub(start), err)
		}
	}
	e.now = start.Add(12 * time.Hour)
	if _, err := e.a.Authenticate(ctx, token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("absolute limit: %v", err)
	}
	token, _ = e.a.StartSession(ctx, "u1", "")
	e.now = e.now.Add(time.Hour)
	if _, err := e.a.Authenticate(ctx, token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("idle limit: %v", err)
	}
	token, _ = e.a.StartSession(ctx, "u1", "")
	if err := e.a.LogoutUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.Authenticate(ctx, token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("after logout: %v", err)
	}
}

func TestMiddleware(t *testing.T) {
	e := newEnv(t)
	token, err := e.a.StartSession(context.Background(), "u1", "")
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, found := auth.UserFrom(r.Context()); !found || u.ID != "u1" {
			t.Error("no user in context")
		}
	})
	for name, tt := range map[string]struct {
		method, origin, header, token string
		min                           auth.Role
		want                          int
	}{
		"read":              {"GET", "", "", token, auth.RoleViewer, 200},
		"change":            {"POST", originA, "1", token, auth.RoleOperator, 200},
		"no header":         {"POST", originA, "", token, auth.RoleOperator, 403},
		"no origin":         {"POST", "", "1", token, auth.RoleOperator, 403},
		"other hub origin":  {"DELETE", originB, "1", token, auth.RoleOperator, 403},
		"foreign origin":    {"POST", "https://evil.com", "1", token, auth.RoleOperator, 403},
		"owner only":        {"GET", "", "", token, auth.RoleOwner, 403},
		"signed out":        {"GET", "", "", "", auth.RoleViewer, 401},
		"made up token":     {"GET", "", "", "x", auth.RoleViewer, 401},
		"unknown role need": {"GET", "", "", token, auth.Role("root"), 403},
	} {
		r := httptest.NewRequest(tt.method, "/", nil)
		if tt.origin != "" {
			r.Header.Set("Origin", tt.origin)
		}
		r.Header.Set("X-Warden", tt.header)
		if tt.token != "" {
			r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: tt.token})
		}
		w := httptest.NewRecorder()
		e.a.CSRF(e.a.Require(tt.min, ok)).ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s: %d, want %d", name, w.Code, tt.want)
		}
	}
	w := httptest.NewRecorder()
	auth.SetCookie(w, token)
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-warden" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("%+v", c)
	}
}

func TestLimiter(t *testing.T) {
	now := time.Now()
	l := auth.NewLimiter(func() time.Time { return now })
	count := func(ip func(int) string) (n int) {
		for i := range 100 {
			if l.Allow(ip(i)) {
				n++
			}
		}
		return n
	}
	if n := count(func(int) string { return "192.0.2.1:9" }); n != 10 {
		t.Fatalf("one address: %d", n)
	}
	// One IPv6 /64 is one client.
	if n := count(func(i int) string { return fmt.Sprintf("[2001:db8::%x]:1", i) }); n != 10 {
		t.Fatalf("one prefix: %d", n)
	}
	if n := count(func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }); n != 10 {
		t.Fatalf("everyone: %d", n)
	}
	for i := range 10000 {
		l.Allow(fmt.Sprintf("10.%d.%d.1", i/256, i%256))
	}
}
