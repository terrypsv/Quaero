// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/finding"
)

func TestParseGitVersion(t *testing.T) {
	for out, want := range map[string][3]int{
		"git version 2.56.1.windows.1":           {2, 56, 1},
		"git version 2.39.5 (Apple Git-154)":     {2, 39, 5},
		"git version 2.40":                       {2, 40, 0},
		"git version 2.50.0.rc1.1.g8db3019401e2": {2, 50, 0},
	} {
		if got, ok := parseGitVersion(out); !ok || got != want {
			t.Errorf("%q = %v (%v), attendu %v", out, got, ok, want)
		}
	}
	if _, ok := parseGitVersion("autre chose"); ok {
		t.Error("une sortie sans version doit etre refusee")
	}
}

func TestOverLimits(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("0123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	size, files := maxCloneBytes, maxCloneFiles
	t.Cleanup(func() { maxCloneBytes, maxCloneFiles = size, files })
	if overLimits(dir) {
		t.Error("trois petits fichiers depassent les bornes")
	}
	maxCloneFiles = 2
	if !overLimits(dir) {
		t.Error("nombre de fichiers non borne")
	}
	maxCloneFiles, maxCloneBytes = files, 25
	if !overLimits(dir) {
		t.Error("taille non bornee")
	}
}

// La surveillance annule le clone avec sa raison, et s'arrete sur demande.
func TestWatchCloneArretePourTaille(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gros"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	size := maxCloneBytes
	maxCloneBytes = 5
	t.Cleanup(func() { maxCloneBytes = size })
	ctx, stop := watchClone(t.Context(), dir)
	<-ctx.Done()
	stop()
	var cf *cloneFailure
	if err := context.Cause(ctx); !errors.As(err, &cf) || cf.Code() != "trop_grand" {
		t.Errorf("cause = %v, attendu trop_grand", err)
	}
}

func TestRemoveMuzzles(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{".semgrepignore", "app/osv-scanner.toml", "app/main.go", ".git/osv-scanner.toml"} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := removeMuzzles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != ".semgrepignore app/osv-scanner.toml" {
		t.Errorf("retires = %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "app", "main.go")); err != nil {
		t.Error("un fichier de code a disparu")
	}
}

// Un lien versionne vers un fichier du poste ne doit pas devenir un lien sur le
// disque: un moteur le suivrait et recopierait le fichier dans le rapport. Le
// test passe par le vrai git, avec les reglages de cloneArgs.
func TestLienSymboliqueDuDepotNeutralise(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git absent, le lien ne peut pas etre teste ici")
	}
	src, secret := t.TempDir(), filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("contenu-prive"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, args...)
		cmd.Dir = src
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// Le lien est ecrit dans l'index sans passer par le disque: le test marche
	// aussi sous Windows, ou creer un lien demande un droit particulier.
	run("", "init", "-q")
	blob := run(filepath.ToSlash(secret), "hash-object", "-w", "--stdin")
	run("", "update-index", "--add", "--cacheinfo", "120000,"+blob+",lien")
	run("", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x")

	dst := filepath.Join(t.TempDir(), "clone")
	args := cloneArgs(filepath.ToSlash(src), dst)
	for i, a := range args {
		// Le transport par fichier, ferme en usage reel, sert ici de reseau.
		args[i] = strings.Replace(a, "protocol.file.allow=never", "protocol.file.allow=always", 1)
	}
	if out, err := exec.Command(git, args...).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	info, err := os.Lstat(filepath.Join(dst, "lien"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("le lien du depot est un lien sur le disque: %v", info.Mode())
	}
	if data, _ := os.ReadFile(filepath.Join(dst, "lien")); strings.Contains(string(data), "contenu-prive") {
		t.Error("le lien donne le contenu d'un fichier du poste")
	}
}

// Un nom de fichier du depot ne pilote pas le terminal.
func TestPrintable(t *testing.T) {
	if got := printable("a\x1b[2Kb\u202ec\r"); got != "a\uFFFD[2Kb\uFFFDc\uFFFD" {
		t.Errorf("printable = %q", got)
	}
	if got := printable("élevée, 100 %"); got != "élevée, 100 %" {
		t.Errorf("texte ordinaire change: %q", got)
	}
}

// Un dossier local n'est jamais modifie: ses fichiers d'exclusion sont nommes, et
// l'operateur sait qu'ils ont compte.
func TestExclusionsDUnDossierLocal(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".semgrepignore")
	if err := os.WriteFile(p, []byte("*"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := muzzlesOf(dir, false)
	if err != nil || m.removed || len(m.files) != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("fichier d'un dossier local efface")
	}
	rep := finding.NewReport(finding.Tool{}, "h", map[string]any{"annotations_exclusion": 2})
	m.stamp(rep)
	if rep.Run.Context["exclusions_respectees"] == nil || rep.Run.Context["exclusions_ignorees"] != nil {
		t.Errorf("contexte = %v", rep.Run.Context)
	}
	if lines := strings.Join(exclusionLines(m, rep, false), "\n"); !strings.Contains(lines, "respectes: .semgrepignore") || !strings.Contains(lines, "respectees: 2") {
		t.Errorf("console:\n%s", lines)
	}
}
