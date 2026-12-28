// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package codescan

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/terrypsv/Quaero/internal/finding"
)

// Ces cibles recoivent ce qu'un depot hostile peut faire ecrire a un moteur.
// Elles ne cherchent pas seulement une panique: elles verifient ce que le reste
// de Quaero tient pour acquis.

// checkFindings verifie les constats tires d'une sortie de moteur.
func checkFindings(t *testing.T, fs []finding.Finding) {
	t.Helper()
	for _, f := range fs {
		if f.ID == "" || f.Status != finding.StatusReview || f.Declared == nil || *f.Declared {
			t.Fatalf("un moteur ne confirme ni ne declare rien: %+v", f)
		}
		if f.Severity != finding.SeverityInfo && severityRank(f.Severity) == 0 {
			t.Fatalf("gravite inconnue %q", f.Severity)
		}
	}
	// La suite de l'analyse passe sur les memes donnees.
	fixCommands(fs)
	kept := uniqueIDs(mergeSameLine(dedupe(fs)))
	publishedSeverity(kept)
	remedies(kept)
	seen := map[string]bool{}
	for _, f := range kept {
		if seen[f.ID] {
			t.Fatalf("identifiant en double: %q", f.ID)
		}
		seen[f.ID] = true
		for _, c := range evidenceValues(f, EvidenceCommand) {
			checkCommand(t, c)
		}
	}
}

// commandRe est ce qu'une commande affichee peut porter: des mots separes par
// une espace. Un mot en @ n'est pas une variable de PowerShell: une barre suit.
var commandRe = regexp.MustCompile(`^(?:go|npm|cargo)(?: (?:[A-Za-z0-9._/+-][A-Za-z0-9._@/+-]*|@[A-Za-z0-9._@+-]*/[A-Za-z0-9._@/+-]*))+$`)

func checkCommand(t *testing.T, c string) {
	t.Helper()
	if !commandRe.MatchString(c) {
		t.Fatalf("commande dangereuse a recopier: %q", c)
	}
}

func FuzzSemgrep(f *testing.F) {
	f.Add([]byte(`{"version":"1","results":[{"check_id":"a.b","path":"x.py","start":{"line":1},"end":{"line":2},"extra":{"message":"m. n","severity":"ERROR","lines":"x","fix":"y","metadata":{"cwe":["CWE-1: x"]}}}],"errors":[{"path":"e"}],"paths":{"scanned":[],"skipped":[{"path":"g","reason":"minified"}]}}`))
	f.Add([]byte(`{"results":[{"extra":{"metadata":{"cwe":"CWE-79"}}}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_ = semgrepNote(raw)
		if fs, err := parseSemgrepAt(raw, t.TempDir()); err == nil {
			checkFindings(t, fs)
		}
	})
}

func FuzzGosec(f *testing.F) {
	f.Add([]byte(`{"Golang errors":{"":[],"a.go":[{"line":1}]},"Issues":[{"severity":"HIGH","confidence":"LOW","rule_id":"G1","details":"d","file":"a.go","line":"1-3","code":"x","cwe":{"id":"1"}}],"Stats":{"files":3}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = gosecCoverage(raw)
		if fs, err := parseGosecAt(raw, "/r"); err == nil {
			checkFindings(t, fs)
		}
	})
}

func FuzzGovulncheck(f *testing.F) {
	f.Add([]byte(realTrace), ".")
	f.Add([]byte(`{"osv":{"id":"GO-1","affected":[{"package":{"name":"m"},"ranges":[{"events":[{"introduced":"0"}]}]}]}}{"finding":{"osv":"GO-1","trace":[{"module":"m"}]}}{"SBOM":{"go_version":"go1"}}`), "sous/mod")
	f.Fuzz(func(t *testing.T, raw []byte, module string) {
		run, err := readGovulncheck(raw)
		if err != nil {
			return
		}
		run.module, run.system = module, "Linux"
		run.anchor("/r")
		checkFindings(t, mergeRuns([]gvcRun{run}))
	})
}

func FuzzOSV(f *testing.F) {
	f.Add([]byte(`{"results":[{"source":{"path":"/r/package-lock.json"},"packages":[{"package":{"name":"@s/p","version":"1.0.0","ecosystem":"npm"},"groups":[{"ids":["G"],"max_severity":"9.8"}],"vulnerabilities":[{"id":"G","aliases":["CVE-1"],"affected":[{"package":{"name":"@s/p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}]}]}]}`))
	f.Add([]byte(`{"results":[{"source":{"path":"a/go.mod"},"packages":[{"package":{"name":"x.y/z","version":"0.1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-1","affected":[{"package":{"name":"x.y/z","ecosystem":"Go"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.2.0"}]}]}]}]}]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if fs, err := parseOSVAt(raw, "/r"); err == nil {
			checkFindings(t, fs)
		}
	})
}

// Une commande proposee se recopie dans un terminal: rien venu du depot ne doit
// pouvoir s'y glisser.
func FuzzUpgradeCommands(f *testing.F) {
	f.Add("npm", "web/package-lock.json", "@scope/nom", "1.0.0", "1.2.0")
	f.Add("Go", "cmd/x/go.mod", "golang.org/x/net", "0.1.0", "0.2.0")
	f.Add("crates.io", "a/Cargo.lock", "serde", "1.0.0", "1.1.0")
	f.Add("crates.io", "a/Cargo.lock", "serde", "1.0.0", "")
	f.Add("npm", "-x/package-lock.json", "a;b", "$(id)", "`id`")
	f.Fuzz(func(t *testing.T, eco, manifest, name, current, version string) {
		for _, c := range upgradeCommands(eco, manifest, name, current, version) {
			checkCommand(t, c)
		}
	})
}

// Un ordre incoherent rendrait une version « corrigee » plus ancienne que celle
// du depot.
func FuzzCompareVersions(f *testing.F) {
	for _, s := range [][3]string{{"1.0.0", "1.0.0-rc1", "v1.0"}, {"1.2rc1", "1.2.dev1", "1.2.post1"}, {"1.0.Final", "1.0-GA", "2"}, {"", "a", "0"}} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		if len(a)+len(b)+len(c) > 200 {
			return
		}
		for _, eco := range []string{"Go", "npm", "PyPI", "Maven", ""} {
			cmp := versionCmp(eco)
			if cmp(a, a) != 0 {
				t.Fatalf("%s: %q differe de lui-meme", eco, a)
			}
			if x, y := cmp(a, b), cmp(b, a); (x > 0) != (y < 0) || (x == 0) != (y == 0) {
				t.Fatalf("%s: %q et %q s'ordonnent dans les deux sens (%d, %d)", eco, a, b, x, y)
			}
			if cmp(a, b) < 0 && cmp(b, c) < 0 && cmp(a, c) >= 0 {
				t.Fatalf("%s: %q < %q < %q, mais pas %q < %q", eco, a, b, c, a, c)
			}
		}
	})
}

func FuzzGoCommandsOutput(f *testing.F) {
	f.Add("--- current/go.mod\n+++ tidy/go.mod\n-require a/b v1\n+	c/d v2\n", "module x\nrequire (\n a/b v1 // indirect\n)\n", "# a/b\n(main module does not need module a/b)\n")
	f.Fuzz(func(_ *testing.T, diff, mod, why string) {
		_, _, _ = parseTidyDiff(diff), requiredModules(mod), parseWhy(why)
	})
}

func FuzzShortMessage(f *testing.F) {
	f.Add("Une phrase. Une autre")
	f.Add(strings.Repeat("é", 200))
	f.Fuzz(func(t *testing.T, s string) {
		if out := shortMessage(s); utf8.ValidString(s) && (!utf8.ValidString(out) || strings.ContainsRune(out, '\n')) {
			t.Fatalf("titre casse: %q", out)
		}
	})
}
