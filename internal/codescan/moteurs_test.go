// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build moteurs

// Ces essais lancent les vrais moteurs et telechargent leurs regles et leurs
// bases:
//
//	go test -tags moteurs -run TestVraisMoteurs ./internal/codescan
//
// Avec -args -figer, leurs sorties sont gardees dans testdata/moteurs.

package codescan

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var freeze = flag.Bool("figer", false, "garder les sorties des moteurs dans testdata/moteurs")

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

func writeDemo(t *testing.T) string {
	t.Helper()
	// Le nom long sous Windows: les moteurs rendent l'un ou l'autre.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range demoFiles {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "mod", "tidy")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, out)
	}
	return dir
}

func TestVraisMoteurs(t *testing.T) {
	dir := writeDemo(t)
	// Comme pour un depot tiers, avec l'environnement durci.
	hard := withUntrusted(withScanEnv(context.Background(), hardenedEnv()))
	engines := []struct {
		Scanner
		args []string
	}{
		{Semgrep{}, semgrepArgs(hard, DefaultSemgrepConfig, dir)},
		{Gosec{}, gosecArgs(hard)},
		{OSVScanner{}, []string{"--format", "json", "-r", dir}},
		{Govulncheck{}, []string{"-json", "-C", dir, "./..."}},
	}
	for _, e := range engines {
		t.Run(e.Name(), func(t *testing.T) {
			t.Parallel()
			// L'etiquette moteurs les demande: un absent est un echec, pas un
			// essai saute que personne ne verrait.
			if !e.Available() {
				t.Fatalf("%s n'est pas installe", e.Name())
			}
			ctx, cancel := context.WithTimeout(hard, 8*time.Minute)
			defer cancel()
			var note EngineNote
			fs, err := e.Scan(withNote(ctx, &note), dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s %s, %d constats", e.Name(), note.Version, len(fs))
			if note.Version == "" {
				t.Error("version illisible")
			}
			checkDemo(t, e.Name(), fs)
			if *freeze {
				keep(ctx, t, e.Name(), note.Version, dir, e.args)
			}
		})
	}
}

// keep range la sortie brute du moteur, sans le dossier d'essai.
func keep(ctx context.Context, t *testing.T, engine, version, dir string, args []string) {
	t.Helper()
	bin, err := resolveBin(engine)
	if err != nil {
		t.Fatal(err)
	}
	res, err := runTool(ctx, bin, dir, args...)
	if err != nil {
		t.Fatal(err)
	}
	raw := res.stdout
	if engine == "govulncheck" {
		raw = onlyFound(t, raw)
	}
	quoted := strings.Trim(string(must(json.Marshal(dir))), `"`)
	for _, d := range []string{quoted, filepath.ToSlash(dir)} {
		raw = bytes.ReplaceAll(raw, []byte(d), []byte(demoRoot))
	}
	if home, _ := os.UserHomeDir(); home != "" && bytes.Contains(raw, []byte(filepath.Base(home))) {
		t.Fatalf("%s: la sortie porte le nom du dossier personnel, rien n'est garde", engine)
	}
	out := filepath.Join("testdata", "moteurs")
	if err := os.MkdirAll(out, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, engine+"_"+version+".json"), append(bytes.TrimSpace(raw), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// onlyFound retire du flux de govulncheck les fiches des failles qu'il n'a pas
// relevees: il les envoie toutes, plusieurs centaines pour la bibliotheque
// standard.
func onlyFound(t *testing.T, raw []byte) []byte {
	t.Helper()
	run, err := readGovulncheck(raw)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for k := range run.best {
		found[run.best[k].OSV] = true
	}
	var out bytes.Buffer
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var msg json.RawMessage
		if err := dec.Decode(&msg); err == io.EOF {
			return out.Bytes()
		} else if err != nil {
			t.Fatal(err)
		}
		var head struct {
			OSV *struct {
				ID string `json:"id"`
			} `json:"osv"`
		}
		if json.Unmarshal(msg, &head) == nil && head.OSV != nil && !found[head.OSV.ID] {
			continue
		}
		out.Write(msg)
		out.WriteByte('\n')
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
