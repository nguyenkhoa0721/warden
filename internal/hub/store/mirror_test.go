package store_test

import (
	"context"
	"errors"
	"testing"

	"warden/internal/hub/store"
)

func TestMirrorRegistry(t *testing.T) {
	ctx := context.Background()
	cipher, err := store.NewCipher("k1", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, store.Options{Dir: t.TempDir(), Cipher: cipher})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	key := func(id string) store.MirrorPasskey {
		return store.MirrorPasskey{CredentialID: []byte(id), Credential: []byte("c-" + id), Label: "label " + id}
	}
	mirror := func(users ...store.MirrorUser) {
		t.Helper()
		if err := s.MirrorRegistry(ctx, users); err != nil {
			t.Fatal(err)
		}
	}
	mirror(store.MirrorUser{ID: "a", Name: "An", Role: store.RoleOwner, Passkeys: []store.MirrorPasskey{key("1")}},
		store.MirrorUser{ID: "b", Name: "An", Role: store.RoleViewer, Passkeys: []store.MirrorPasskey{key("2")}})

	first, err := s.PasskeyByCredentialID(ctx, []byte("1"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := s.User(ctx, "b"); err != nil || b.Name != "An (2)" {
		t.Fatalf("duplicate name: %+v %v", b, err)
	}
	if err := s.CreateSession(ctx, "session-token-of-user-b", "b", false, 1e12); err != nil {
		t.Fatal(err)
	}

	// b leaves, a is renamed and demoted, c takes over b's old name.
	relabelled := key("1")
	relabelled.Label = "other"
	mirror(store.MirrorUser{ID: "a", Name: "Binh", Role: store.RoleOperator, Passkeys: []store.MirrorPasskey{relabelled, key("3")}},
		store.MirrorUser{ID: "c", Name: "An", Role: store.RoleOwner, Passkeys: []store.MirrorPasskey{key("4")}})

	// The row stays for the history, with nothing to sign in with.
	gone, err := s.User(ctx, "b")
	if keys, keyErr := s.Passkeys(ctx, "b"); err != nil || keyErr != nil || len(keys) != 0 ||
		gone.Name != "An (2)" || gone.Role != store.RoleViewer {
		t.Fatalf("removed user: %+v %v %v %v", gone, keys, err, keyErr)
	}
	if _, err := s.Session(ctx, "session-token-of-user-b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("session of removed user: %v", err)
	}
	if _, err := s.PasskeyByCredentialID(ctx, []byte("2")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed passkey: %v", err)
	}
	a, err := s.User(ctx, "a")
	if err != nil || a.Role != store.RoleOperator || a.Name != "Binh" {
		t.Fatalf("user a: %+v %v", a, err)
	}
	kept, err := s.PasskeyByCredentialID(ctx, []byte("1"))
	if err != nil || kept.ID != first.ID || kept.Name != "label 1" {
		t.Fatalf("existing passkey changed: %+v %v", kept, err)
	}
	if keys, err := s.Passkeys(ctx, "a"); err != nil || len(keys) != 2 {
		t.Fatalf("passkeys of a: %v %v", keys, err)
	}
}
