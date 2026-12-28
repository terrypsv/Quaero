// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Le modele de menace cite un test par parade. Un test renomme ou retire y
// laisserait une promesse que plus rien ne verifie.
func TestModeleDeMenaceCiteDesTestsReels(t *testing.T) {
	root := filepath.Join("..", "..")
	doc, err := os.ReadFile(filepath.Join(root, "docs", "modele-de-menace.md"))
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	decl := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`)
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range decl.FindAllSubmatch(src, -1) {
				known[string(m[1])] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	cited := regexp.MustCompile("`((?:Test|Fuzz)\\w+)`").FindAllSubmatch(doc, -1)
	if len(cited) < 30 {
		t.Fatalf("%d tests cites seulement", len(cited))
	}
	for _, m := range cited {
		if !known[string(m[1])] {
			t.Errorf("%s est cite mais n'existe pas", m[1])
		}
	}
}
