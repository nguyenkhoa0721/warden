package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	// CookieName is the session cookie. The __Host- prefix makes the browser
	// refuse it unless it is Secure, for "/" and bound to this host alone.
	CookieName = "__Host-warden"

	maxSessionAge = 12 * time.Hour
	// MaxIdle is how long a session lives without a request.
	MaxIdle = time.Hour
	// touchEvery avoids a database write on every request.
	touchEvery = time.Minute
	tokenBytes = 32
)

func tokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// StartSession signs userID in and ends the session oldToken, so that a token
// never survives a sign-in. It is for callers that have just verified the
// person, such as the end of setup.
func (a *Authenticator) StartSession(ctx context.Context, userID, oldToken string) (string, error) {
	if oldToken != "" {
		if err := a.Logout(ctx, oldToken); err != nil {
			return "", err
		}
	}
	raw := make([]byte, tokenBytes)
	rand.Read(raw) // never fails
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := a.now()
	if err := a.sessions.CreateSession(ctx, Session{TokenHash: tokenHash(token), UserID: userID, CreatedAt: now, LastSeenAt: now}); err != nil {
		return "", fmt.Errorf("auth: create session: %w", err)
	}
	return token, nil
}

// Authenticate returns the user a token belongs to. The user is read each time,
// so a demotion or removal takes effect at once.
func (a *Authenticator) Authenticate(ctx context.Context, token string) (User, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return User{}, ErrUnauthenticated
	}
	hash := tokenHash(token)
	s, err := a.sessions.Session(ctx, hash)
	if errors.Is(err, ErrNotFound) {
		return User{}, ErrUnauthenticated
	}
	if err != nil {
		return User{}, fmt.Errorf("auth: read session: %w", err)
	}
	now := a.now()
	if !now.Before(s.CreatedAt.Add(maxSessionAge)) || !now.Before(s.LastSeenAt.Add(MaxIdle)) {
		if err := a.sessions.DeleteSession(ctx, hash); err != nil {
			return User{}, fmt.Errorf("auth: delete expired session: %w", err)
		}
		return User{}, ErrUnauthenticated
	}
	u, err := a.users.User(ctx, s.UserID)
	if errors.Is(err, ErrNotFound) || (err == nil && u.Disabled) {
		return User{}, ErrUnauthenticated
	}
	if err != nil {
		return User{}, fmt.Errorf("auth: read user: %w", err)
	}
	if now.Sub(s.LastSeenAt) >= touchEvery {
		if err := a.sessions.TouchSession(ctx, hash, now); err != nil {
			return User{}, fmt.Errorf("auth: touch session: %w", err)
		}
	}
	return u, nil
}

// Logout ends one session.
func (a *Authenticator) Logout(ctx context.Context, token string) error {
	if err := a.sessions.DeleteSession(ctx, tokenHash(token)); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("auth: delete session: %w", err)
	}
	return nil
}

// LogoutUser ends every session of a user, after their passkeys or role change.
func (a *Authenticator) LogoutUser(ctx context.Context, userID string) error {
	if err := a.sessions.DeleteUserSessions(ctx, userID); err != nil {
		return fmt.Errorf("auth: delete sessions: %w", err)
	}
	return nil
}

func cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: CookieName, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

// SetCookie sends the session token to the browser.
func SetCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, cookie(token, int(maxSessionAge.Seconds())))
}

// ClearCookie removes the session cookie.
func ClearCookie(w http.ResponseWriter) { http.SetCookie(w, cookie("", -1)) }

// Token returns the session token of a request, or "".
func Token(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}
