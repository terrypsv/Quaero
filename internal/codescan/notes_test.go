// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package codescan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/finding"
)

// realTrace est une sortie de govulncheck 1.11.0, telle quelle: le symbole fautif
// est dans la dependance, l'appel dans le module analyse.
const realTrace = `{"osv":{"id":"GO-2022-1059","summary":"DoS"}}
{"finding": {"osv": "GO-2022-1059", "fixed_version": "v0.3.8", "trace": [{"module": "golang.org/x/text", "version": "v0.3.7", "package": "golang.org/x/text/language", "function": "ParseAcceptLanguage", "position": {"filename": "language/parse.go", "offset": 5495, "line": 158, "column": 6}}, {"module": "preuve", "package": "preuve", "function": "main", "position": {"filename": "main.go", "offset": 115, "line": 9, "column": 53}}]}}`

// La preuve nomme un fichier du depot, sous-module compris, jamais un fichier de
// la dependance.
func TestLieuDeLAppelDansLeDepot(t *testing.T) {
	root := t.TempDir()
	for _, c := range []struct{ module, file, want string }{
		{".", "main.go", "main.go:9"},
		{"cmd/console", "main.go", "cmd/console/main.go:9"},
		{".", filepath.ToSlash(filepath.Join(root, "app", "main.go")), "app/main.go:9"},
	} {
		run, err := readGovulncheck([]byte(strings.Replace(realTrace, `"filename": "main.go"`, `"filename": "`+c.file+`"`, 1)))
		if err != nil {
			t.Fatal(err)
		}
		run.module = c.module
		run.anchor(root)
		f := mergeRuns([]gvcRun{run})[0]
		var got string
		for _, e := range f.Evidence {
			if e.Type == "location" {
				got = e.Data
			}
		}
		if got != c.want || !strings.Contains(f.Observed, "appele depuis "+c.want) || strings.Contains(f.Observed, "parse.go") {
			t.Errorf("module %s: lieu %q, observe %q, attendu %q", c.module, got, f.Observed, c.want)
		}
	}
}

func TestCompteDesAnnotations(t *testing.T) {
	dir := t.TempDir()
	for p, text := range map[string]string{
		"a.go":            "x() // #nosec G204 -- raison\ny() //nosec\nz() // gosec:disable G101\n",
		"b.py":            "f()  # nosemgrep: regle\ng()  # nosem\n",
		"c.html":          "<!-- nosemgrep -->\n",
		"d.md":            "Le mot nosec dans une phrase, et nosemgrep aussi.\n",
		"node_modules/e":  "# nosec\n",
		".git/config":     "# nosec\n",
		"sous/f.js":       "h() /* nosemgrep */\n",
		"sous/nosecurite": "// nosecurite n'est pas une annotation\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// 3 en Go, 2 en Python, 1 en HTML, 1 dans node_modules, 1 en JavaScript.
	if n, more := countAnnotations(t.Context(), dir); n != 8 || more {
		t.Errorf("annotations = %d (arrete: %v), attendu 8", n, more)
	}
	old := maxWalkEntries
	maxWalkEntries = 2
	t.Cleanup(func() { maxWalkEntries = old })
	if _, more := countAnnotations(t.Context(), dir); !more {
		t.Error("compte non borne")
	}
}

func TestNotesDesMoteurs(t *testing.T) {
	n := semgrepNote([]byte(`{"version":"1.190.0","results":[],"errors":[{"path":"a"},{"path":"a"}],"paths":{"scanned":["b","c"],"skipped":[{"path":"d","reason":"exceeded_size_limit"}]}}`))
	if n != (EngineNote{Version: "1.190.0", Files: 2, Unread: 2}) {
		t.Errorf("semgrep: %+v", n)
	}
	if read, unread := gosecCoverage([]byte(`{"Golang errors":{"":[],"a.go":[]},"Issues":[],"Stats":{"files":7}}`)); read != 7 || unread != 1 {
		t.Errorf("gosec: %d lus, %d non lus", read, unread)
	}
	// Une sortie illisible ne fabrique pas de chiffre.
	if n := semgrepNote([]byte("panne")); n != (EngineNote{}) {
		t.Errorf("sortie illisible: %+v", n)
	}
}

// noting est un moteur qui remplit sa note.
type noting struct{ fakeScanner }

func (n noting) Scan(ctx context.Context, _ string) ([]finding.Finding, error) {
	*noteOf(ctx) = EngineNote{Version: "1.2.3", Files: 4}
	return nil, nil
}

func TestRapportPorteLesMoteurs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("x() // #nosec\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(t.Context(), dir, "test", noting{fakeScanner{name: "m", available: true}}, fakeScanner{name: "absent"})
	if err != nil {
		t.Fatal(err)
	}
	engines, _ := rep.Run.Context["moteurs"].(map[string]EngineNote)
	if len(engines) != 1 || engines["m"] != (EngineNote{Version: "1.2.3", Files: 4}) {
		t.Errorf("moteurs = %+v", engines)
	}
	if rep.Run.Context["annotations_exclusion"] != 1 {
		t.Errorf("annotations = %v", rep.Run.Context["annotations_exclusion"])
	}
}

func TestNiveauSemgrepInconnuSeDit(t *testing.T) {
	fs, err := parseSemgrep([]byte(`{"results":[{"check_id":"r","path":"a.py","start":{"line":1},"extra":{"message":"m","severity":"NOUVEAU","lines":"x"}}]}`))
	if err != nil || len(fs) != 1 {
		t.Fatal(err, fs)
	}
	if fs[0].Severity != finding.SeverityMedium || !strings.Contains(fs[0].Observed, "NOUVEAU") {
		t.Errorf("%s: %q", fs[0].Severity, fs[0].Observed)
	}
}
