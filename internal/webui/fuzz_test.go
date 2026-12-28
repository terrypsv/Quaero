// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package webui

import (
	"path/filepath"
	"strings"
	"testing"
)

// Une cible saisie est un depot GitHub ou un dossier local existant, jamais un
// partage reseau: le lire enverrait l'identite de l'utilisateur a ce serveur.
func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"a/b", `\\srv\part`, "//srv/part", "/", `C:\`, "/tmp/..", ` \\srv`, `\/srv/x`, `/\srv\x`, `\\?\UNC\srv\x`, "C:relatif"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		// Un chemin reseau fuzze sortirait vraiment de la machine: seule sa
		// forme est verifiee.
		if networkPath(raw) {
			if _, err := ParseTarget(raw); err == nil {
				t.Fatalf("chemin reseau accepte: %q", raw)
			}
			return
		}
		got, err := ParseTarget(raw)
		if err != nil || !got.Local() {
			return
		}
		if !filepath.IsAbs(got.Dir) || filepath.Dir(got.Dir) == got.Dir || strings.HasPrefix(got.Dir, `\\`) {
			t.Fatalf("%q accepte comme dossier %q", raw, got.Dir)
		}
	})
}
