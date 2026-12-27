// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package github

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/vault"
)

var errNoVault = errors.New("aucun coffre dans les tests")

// Aucun test de ce paquet ne touche le coffre de l'utilisateur.
func TestMain(m *testing.M) {
	openVault = func() (vault.Vault, error) { return nil, errNoVault }
	os.Exit(m.Run())
}

// memVault est un coffre en memoire, qui peut tomber en panne.
type memVault struct {
	secret  string
	setErr  error
	getErr  error
	deletes int
}

func (*memVault) Name() string { return "le coffre de test" }
func (v *memVault) Get() (string, error) {
	if v.getErr != nil {
		return "", v.getErr
	}
	if v.secret == "" {
		return "", vault.ErrAbsent
	}
	return v.secret, nil
}
func (v *memVault) Set(s string) error {
	if v.setErr == nil {
		v.secret = s
	}
	return v.setErr
}
func (v *memVault) Delete() error { v.deletes++; v.secret = ""; return nil }

func withVault(t *testing.T, v *memVault) string {
	t.Helper()
	home := withHome(t)
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	old := openVault
	openVault = func() (vault.Vault, error) { return v, nil }
	t.Cleanup(func() { openVault = old })
	return filepath.Join(home, configDir, configFile)
}

func TestJetonRangeDansLeCoffre(t *testing.T) {
	v := &memVault{}
	path := withVault(t, v)
	saved, err := SaveToken("ghp_nouveau")
	if err != nil || saved.Plain != nil || saved.Where != v.Name() {
		t.Fatalf("range dans %+v, err=%v", saved, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("un fichier en clair existe alors que le coffre a pris le jeton")
	}
	if c := Resolve(); c.Token != "ghp_nouveau" || c.Source != SourceVault || len(c.Notices) != 0 {
		t.Errorf("relu: %+v", c)
	}
	if err := ForgetToken(); err != nil || v.secret != "" {
		t.Errorf("jeton non oublie: err=%v", err)
	}
}

// L'ancien fichier est deplace une fois, puis efface, et cela se dit.
func TestMigrationDuFichier(t *testing.T) {
	v := &memVault{}
	path := withVault(t, v)
	if err := writeConfig(path, "ghp_ancien"); err != nil {
		t.Fatal(err)
	}
	c := Resolve()
	if c.Token != "ghp_ancien" || c.Source != SourceVault || v.secret != "ghp_ancien" {
		t.Fatalf("migration: %+v, coffre %q", c, v.secret)
	}
	if len(c.Notices) != 1 || strings.Contains(c.Notices[0], "ghp_") {
		t.Errorf("annonce = %q", c.Notices)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("le fichier en clair est encore la")
	}
	if c := Resolve(); c.Token != "ghp_ancien" || len(c.Notices) != 0 {
		t.Errorf("second demarrage: %+v", c)
	}
}

// Un coffre en panne ne fait jamais perdre le jeton: le fichier reste.
func TestMigrationRateeGardeLeFichier(t *testing.T) {
	v := &memVault{setErr: errors.New("coffre verrouille")}
	path := withVault(t, v)
	if err := writeConfig(path, "ghp_ancien"); err != nil {
		t.Fatal(err)
	}
	c := Resolve()
	if c.Token != "ghp_ancien" || c.Source != SourceFile {
		t.Errorf("jeton perdu: %+v", c)
	}
	if len(c.Notices) != 1 || !strings.Contains(c.Notices[0], "coffre verrouille") || strings.Contains(c.Notices[0], "ghp_") {
		t.Errorf("annonce = %q", c.Notices)
	}
	if _, err := os.Stat(path); err != nil {
		t.Error("fichier efface alors que le coffre a refuse le jeton")
	}
}

func TestRepliAnnonce(t *testing.T) {
	path := withVault(t, &memVault{setErr: errors.New("coffre verrouille")})
	saved, err := SaveToken("ghp_secret")
	if err != nil || saved.Where != path {
		t.Fatalf("repli: %+v, %v", saved, err)
	}
	if w := saved.PlainWarning(); !strings.Contains(w, "en clair") || !strings.Contains(w, "coffre verrouille") || strings.Contains(w, "ghp_") {
		t.Errorf("avertissement = %q", w)
	}
}

func TestCoffreMuetSeDit(t *testing.T) {
	withVault(t, &memVault{getErr: errors.New("verrouille")})
	if c := Resolve(); c.Token != "" || len(c.Notices) != 1 || !strings.Contains(c.Notices[0], "verrouille") {
		t.Errorf("coffre muet: %+v", c)
	}
}

// Un jeton qui n'en a pas la forme est refuse avant d'etre range, sans etre
// recopie dans l'erreur.
func TestJetonMalformeRefuse(t *testing.T) {
	withVault(t, &memVault{})
	_, err := SaveToken("mon mot de passe")
	if err == nil || strings.Contains(err.Error(), "mot de passe") {
		t.Errorf("err = %v", err)
	}
}

func TestPortees(t *testing.T) {
	for header, warn := range map[string]bool{"": false, "repo, workflow": true, "public_repo": true} {
		c, srv := testClient(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rate_limit" {
				t.Errorf("chemin %s: la verification ne doit pas depenser de quota", r.URL.Path)
			}
			w.Header().Set("X-OAuth-Scopes", header)
			_, _ = w.Write([]byte("{}"))
		})
		scopes, err := c.CheckToken(t.Context())
		srv.Close()
		got := ScopeWarning(scopes)
		if err != nil || (got != "") != warn {
			t.Errorf("%q: avertissement %q, err=%v", header, got, err)
		}
		for _, s := range scopes {
			if !strings.Contains(got, s) {
				t.Errorf("portee %s absente de %q", s, got)
			}
		}
	}
	c, srv := testClient(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	defer srv.Close()
	if _, err := c.CheckToken(t.Context()); !errors.Is(err, ErrTokenRefused) || strings.Contains(err.Error(), c.Token) {
		t.Errorf("jeton refuse: %v", err)
	}
}
