package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/signer/authtest"
)

func (e *env) stepUp(t *testing.T, user auth.User, action, request string) []byte {
	t.Helper()
	raw, err := e.a.BeginStepUp(context.Background(), user, action, []byte(request))
	if err != nil {
		t.Fatal(err)
	}
	var options struct {
		Challenge        string `json:"challenge"`
		UserVerification string `json:"userVerification"`
		Allow            []any  `json:"allowCredentials"`
	}
	if err := json.Unmarshal(raw, &options); err != nil || options.UserVerification != "required" || len(options.Allow) == 0 {
		t.Fatalf("%v %s", err, raw)
	}
	c, err := base64.RawURLEncoding.DecodeString(options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStepUp(t *testing.T) {
	ctx := context.Background()
	const action, body = "ai_client.update", `{"id":"1","level":"propose"}`
	setup := func(t *testing.T) (*env, auth.User, auth.User, *authtest.Authenticator) {
		e := newEnv(t)
		other := authtest.New(rpID, originA)
		other.UserHandle = []byte("u2")
		e.store.users["u2"] = auth.User{ID: "u2", Role: auth.RoleOwner}
		e.store.keys["u2"] = []auth.Passkey{{CredentialID: other.ID, PublicKey: other.PublicKey()}}
		return e, e.store.users["u1"], e.store.users["u2"], other
	}

	t.Run("confirmed once", func(t *testing.T) {
		e, me, _, _ := setup(t)
		response := e.key.Assert(e.stepUp(t, me, action, body))
		if err := e.a.FinishStepUp(ctx, me, action, []byte(body), response); err != nil {
			t.Fatal(err)
		}
		if err := e.a.FinishStepUp(ctx, me, action, []byte(body), response); !errors.Is(err, auth.ErrStepUp) {
			t.Fatalf("reuse: %v", err)
		}
	})

	type finish struct {
		user         auth.User
		action, body string
		response     []byte
	}
	tests := map[string]func(*env, auth.User, auth.User, *authtest.Authenticator, *finish){
		"action swap": func(_ *env, _, _ auth.User, _ *authtest.Authenticator, f *finish) { f.action = "user.delete" },
		"body swap": func(_ *env, _, _ auth.User, _ *authtest.Authenticator, f *finish) {
			f.body = `{"id":"1","level":"act"}`
		},
		"another user's passkey": func(e *env, me, _ auth.User, k *authtest.Authenticator, f *finish) {
			f.response = k.Assert(e.stepUp(t, me, action, body))
		},
		"another user's passkey claiming to be me": func(e *env, me, _ auth.User, k *authtest.Authenticator, f *finish) {
			k.UserHandle = []byte(me.ID)
			f.response = k.Assert(e.stepUp(t, me, action, body))
		},
		"finished by another user": func(_ *env, _, other auth.User, _ *authtest.Authenticator, f *finish) { f.user = other },
		"sign-in assertion": func(e *env, _, _ auth.User, _ *authtest.Authenticator, f *finish) {
			f.response = e.key.Assert(e.challenge(t, "192.0.2.1"))
		},
		"too late": func(e *env, _, _ auth.User, _ *authtest.Authenticator, _ *finish) {
			e.now = e.now.Add(5 * time.Minute)
		},
		"no user verification": func(e *env, me, _ auth.User, _ *authtest.Authenticator, f *finish) {
			e.key.Flags = authtest.FlagUserPresent
			f.response = e.key.Assert(e.stepUp(t, me, action, body))
		},
		"disabled since": func(e *env, me, _ auth.User, _ *authtest.Authenticator, _ *finish) {
			me.Disabled = true
			e.store.users[me.ID] = me
		},
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			e, me, other, otherKey := setup(t)
			f := finish{user: me, action: action, body: body, response: e.key.Assert(e.stepUp(t, me, action, body))}
			edit(e, me, other, otherKey, &f)
			if err := e.a.FinishStepUp(ctx, f.user, f.action, []byte(f.body), f.response); !errors.Is(err, auth.ErrStepUp) {
				t.Fatal(err)
			}
		})
	}

	t.Run("a step-up assertion does not sign in", func(t *testing.T) {
		e, me, _, _ := setup(t)
		response := e.key.Assert(e.stepUp(t, me, action, body))
		if _, _, err := e.a.FinishLogin(ctx, "192.0.2.1", response, ""); !errors.Is(err, auth.ErrLogin) {
			t.Fatal(err)
		}
	})
}
