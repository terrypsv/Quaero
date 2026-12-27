// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	for _, ok := range []string{"ghp_abcDEF123", "github_pat_11A_b", "a.b-c", "YWJj+/="} {
		if !Valid(ok) {
			t.Errorf("%q refuse", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a\nb", `a"b`, "a'b", "a;b", "a$b", "é", strings.Repeat("a", 1025)} {
		if Valid(bad) {
			t.Errorf("%q accepte", bad)
		}
	}
}

func TestOpenRefuseUnNomInvalide(t *testing.T) {
	for _, bad := range []string{"", "a b", "-s x", "a;b", "A"} {
		if _, err := Open(bad, "github"); err == nil && bad != "" {
			t.Errorf("service %q accepte", bad)
		}
		if _, err := Open("quaero", bad); err == nil {
			t.Errorf("compte %q accepte", bad)
		}
	}
}

// fakeVault rend autre chose que ce qu'on y met.
type fakeVault struct{ got string }

func (fakeVault) Name() string           { return "un faux coffre" }
func (f fakeVault) Get() (string, error) { return f.got, nil }
func (fakeVault) Set(string) error       { return nil }
func (fakeVault) Delete() error          { return nil }

// Un coffre qui dit avoir ecrit sans l'avoir fait est une panne: le fichier en
// clair serait sinon efface sur sa parole.
func TestStoreRelit(t *testing.T) {
	if err := Store(fakeVault{"autre"}, "secret"); err == nil {
		t.Error("un coffre qui perd le secret doit echouer")
	}
	if err := Store(fakeVault{"secret"}, "secret"); err != nil {
		t.Error(err)
	}
}

// Le vrai coffre du systeme, a un emplacement propre au test. Il est touche sous
// Windows, ou il ne demande rien. Ailleurs il peut ouvrir une fenetre: le test
// ne tourne qu'a la demande.
func TestCoffreDuSysteme(t *testing.T) {
	if os.Getenv("QUAERO_TEST_COFFRE") == "" {
		t.Skip("coffre du systeme non touche sans QUAERO_TEST_COFFRE=1")
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	v, err := Open("quaero-essai", "t-"+hex.EncodeToString(raw[:6]))
	if err != nil {
		t.Skipf("pas de coffre ici: %v", err)
	}
	t.Cleanup(func() { _ = v.Delete() })

	if _, err := v.Get(); !errors.Is(err, ErrAbsent) {
		t.Fatalf("coffre vide: %v, attendu ErrAbsent", err)
	}
	for _, secret := range []string{"ghp_" + hex.EncodeToString(raw), "github_pat_" + strings.Repeat("x", 90)} {
		if err := Store(v, secret); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(); !errors.Is(err, ErrAbsent) {
		t.Errorf("secret encore la apres effacement: %v", err)
	}
	if err := v.Delete(); err != nil {
		t.Errorf("effacer un absent: %v", err)
	}
}
