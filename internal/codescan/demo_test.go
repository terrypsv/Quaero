// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package codescan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/finding"
)

// demoFiles est un petit depot aux failles connues. Il n'existe que le temps d'un
// test: versionne, son go.mod et son package-lock.json seraient pris pour des
// dependances de Quaero.
var demoFiles = map[string]string{
	"go.mod": "module exemple.test/demo\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.5\n",
	"main.go": `package main

import (
	"crypto/md5"
	"fmt"
	"os"

	"golang.org/x/text/language"
)

func main() {
	fmt.Printf("%x\n", md5.Sum([]byte(os.Args[1])))
	fmt.Println(language.Parse(os.Args[1]))
}
`,
	"outil.py": `import subprocess
import sys

subprocess.call("ls " + sys.argv[1], shell=True)
`,
	"web/package.json": `{"name":"demo","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}
`,
	"web/package-lock.json": `{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "demo", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
    "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}
  }
}
`,
}

// demoWant est ce que chaque moteur doit y trouver, quelle que soit sa version:
// une partie de l'identifiant ou d'une reference, et le lieu.
var demoWant = map[string]struct{ ref, where string }{
	"semgrep":     {"subprocess-shell-true", "outil.py"},
	"gosec":       {"G401", "main.go"},
	"osv-scanner": {"GHSA-35jh-r3h4-6jhm", "web/package-lock.json"},
	"govulncheck": {"GO-2021-0113", "main.go"},
}

// checkDemo verifie que la faille plantee pour ce moteur est relevee au bon
// endroit, avec une gravite lue.
func checkDemo(t *testing.T, engine string, fs []finding.Finding) {
	t.Helper()
	checkFindings(t, fs)
	want := demoWant[engine]
	for _, f := range fs {
		all := f.ID + " " + f.Title + " " + referenceStrings(f) + " " + strings.Join(evidenceStrings(f), " ")
		if strings.Contains(all, want.ref) && strings.Contains(all+" "+f.Target.Identifier, want.where) {
			return
		}
	}
	t.Errorf("%s: %s dans %s introuvable parmi %d constats", engine, want.ref, want.where, len(fs))
	for _, f := range fs[:min(len(fs), 5)] {
		t.Logf("%s | %s | %s | %v", f.ID, f.Title, f.Target.Identifier, evidenceStrings(f))
	}
}

func referenceStrings(f finding.Finding) string {
	var out []string
	for _, r := range f.References {
		out = append(out, r.ID)
	}
	return strings.Join(out, " ")
}

func evidenceStrings(f finding.Finding) []string {
	var out []string
	for _, e := range f.Evidence {
		out = append(out, e.Data)
	}
	return out
}

// demoRoot remplace, dans une sortie figee, le dossier ou elle a ete produite.
const demoRoot = "/demo"

// Les vraies sorties de chaque moteur, par version, se relisent sans lui. Elles
// viennent de TestVraisMoteurs avec -figer.
func TestSortiesFigees(t *testing.T) {
	seen := map[string]bool{}
	files, err := filepath.Glob(filepath.Join("testdata", "moteurs", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		engine, version, _ := strings.Cut(name, "_")
		seen[engine] = true
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			fs, note, err := parseRaw(engine, raw)
			if err != nil {
				t.Fatal(err)
			}
			if note.Version != "" && note.Version != version {
				t.Errorf("version lue %q, attendue %q", note.Version, version)
			}
			if (engine == "semgrep" || engine == "gosec") && note.Files == 0 {
				t.Error("nombre de fichiers lus introuvable")
			}
			checkDemo(t, engine, fs)
		})
	}
	for engine := range demoWant {
		if !seen[engine] {
			t.Errorf("aucune sortie figee de %s", engine)
		}
	}
}

// parseRaw lit la sortie brute d'un moteur comme le fait son analyse.
func parseRaw(engine string, raw []byte) ([]finding.Finding, EngineNote, error) {
	switch engine {
	case "semgrep":
		fs, err := parseSemgrepAt(raw, demoRoot)
		return fs, semgrepNote(raw), err
	case "gosec":
		fs, err := parseGosecAt(raw, demoRoot)
		read, unread := gosecCoverage(raw)
		return fs, EngineNote{Files: read, Unread: unread}, err
	case "osv-scanner":
		fs, err := parseOSVAt(raw, demoRoot)
		return fs, EngineNote{}, err
	}
	run, err := readGovulncheck(raw)
	if err != nil {
		return nil, EngineNote{}, err
	}
	run.module, run.system = ".", "Linux"
	run.anchor(demoRoot)
	return mergeRuns([]gvcRun{run}), EngineNote{}, nil
}
