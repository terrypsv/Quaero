// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package codescan

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"io"
	"io/fs"
	"os"
	"regexp"
)

// Un rapport vaut ce que valent les moteurs qui l'ont produit. Un gosec trop
// ancien pour lire le code compile par un Go recent en rate la moitie sans rien
// dire: la version de chaque moteur et le nombre de fichiers lus le montrent.

// EngineNote est ce qu'on sait d'un moteur en plus de ses constats.
type EngineNote struct {
	// Version est vide quand le moteur ne la dit pas.
	Version string `json:"version,omitempty"`
	// Files est le nombre de fichiers lus, pour les moteurs qui le comptent.
	Files int `json:"fichiers,omitempty"`
	// Unread est le nombre de fichiers que le moteur n'a pas su lire.
	Unread int `json:"non_lus,omitempty"`
}

type noteKey struct{}

// withNote attache a ctx la note que le moteur remplit.
func withNote(ctx context.Context, n *EngineNote) context.Context {
	return context.WithValue(ctx, noteKey{}, n)
}

// noteOf rend la note du moteur en cours. Hors d'une analyse, elle se perd.
func noteOf(ctx context.Context) *EngineNote {
	if n, ok := ctx.Value(noteKey{}).(*EngineNote); ok {
		return n
	}
	return &EngineNote{}
}

var versionRe = regexp.MustCompile(`\d+\.\d+\.\d+[0-9A-Za-z.+-]*`)

// binVersion rend la version d'un moteur ecrit en Go. Elle se lit dans le
// binaire, sans le lancer: installe par go install, gosec se dit « dev ». Un
// binaire de publication n'y porte pas toujours la sienne, il est alors
// interroge.
func binVersion(ctx context.Context, bin string) string {
	if info, err := buildinfo.ReadFile(bin); err == nil {
		if v := versionRe.FindString(info.Main.Version); v != "" {
			return v
		}
	}
	res, err := runTool(ctx, bin, os.TempDir(), "--version")
	if err != nil {
		return ""
	}
	return versionRe.FindString(string(res.stdout))
}

// Bornes du compte des annotations: assez pour un grand depot, pas assez pour
// qu'un clone geant retarde l'analyse.
const (
	maxAnnotatedFile  = 1 << 20
	maxAnnotatedTotal = 256 << 20
)

// annotationRe reconnait, dans un commentaire, une annotation par laquelle un
// auteur fait taire gosec ou semgrep.
var annotationRe = regexp.MustCompile(`(?://|#|/\*|<!--|--)[ \t]*(?:nosec\b|gosec:disable\b|nosemgrep\b|nosem\b)`)

// countAnnotations compte les lignes du depot qui portent une telle annotation.
// more dit que le compte s'est arrete avant la fin. Aucun lien n'est suivi, et
// rien n'est lu hors du depot.
func countAnnotations(ctx context.Context, dir string) (n int, more bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, true
	}
	defer root.Close()
	seen, total := 0, int64(0)
	_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if seen++; seen > maxWalkEntries || total > maxAnnotatedTotal || ctx.Err() != nil {
			more = true
			return fs.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := root.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > maxAnnotatedFile {
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(f, maxAnnotatedFile))
		total += int64(len(data))
		if err != nil || !(bytes.Contains(data, []byte("nosec")) || bytes.Contains(data, []byte("nosem")) || bytes.Contains(data, []byte("gosec:disable"))) {
			return nil
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, maxAnnotatedFile+1)
		for sc.Scan() {
			if annotationRe.Match(sc.Bytes()) {
				n++
			}
		}
		return nil
	})
	return n, more
}
