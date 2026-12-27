// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package codescan

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/finding"
)

func find(t *testing.T, fs []finding.Finding, id string) finding.Finding {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("constat %s absent de %+v", id, fs)
	return finding.Finding{}
}

// Un fichier que semgrep n'a pas su lire se dit, un fichier de test ecarte par
// ses reglages d'origine n'est pas une panne.
func TestSemgrepDitCeQuIlNAPasLu(t *testing.T) {
	raw := `{"results":[],"errors":[{"level":"warn","message":"Syntax error at line 1","path":"/r/casse.py"},{"level":"warn","message":"autre","path":"/r/casse.py"}],
"paths":{"scanned":["/r/a.py"],"skipped":[{"path":"/r/gros.js","reason":"exceeded_size_limit"},{"path":"/r/tests/x.py","reason":"semgrepignore_patterns_match"}]}}`
	fs, err := parseSemgrep([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	got := find(t, fs, "QRO-SCAN-PARTIEL-semgrep").Observed
	for _, want := range []string{"2 fichier(s)", "casse.py", "gros.js"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q absent de %q", want, got)
		}
	}
	if strings.Contains(got, "tests/x.py") {
		t.Errorf("fichier ecarte d'office compte comme une panne: %q", got)
	}
}

// Aucun fichier lu n'est pas un depot sain.
func TestSemgrepRienLu(t *testing.T) {
	fs, err := parseSemgrep([]byte(`{"results":[],"errors":[],"paths":{"scanned":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	find(t, fs, "QRO-SCAN-VIDE-semgrep")
}

func TestGosecDitCeQuIlNAPasCompile(t *testing.T) {
	fs, err := parseGosec([]byte(`{"Golang errors":{"":[{"line":0,"column":0,"error":"# paquet"}],"/r/b.go":[{"line":1,"column":1,"error":"expected 'package'"}],"/r/a.go":[{"line":3,"column":2,"error":"undefined: x"}]},"Issues":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := find(t, fs, "QRO-SCAN-PARTIEL-gosec").Observed; !strings.Contains(got, "2 fichier(s)") || !strings.Contains(got, "a.go") {
		t.Errorf("observe = %q", got)
	}
}

// Sur un depot tiers, les annotations de l'auteur audite ne cachent rien. Sur
// un dossier de confiance, elles gardent le tri deja fait.
func TestAnnotationsIgnoreesSurUnDepotTiers(t *testing.T) {
	trusted, hostile := context.Background(), withUntrusted(context.Background())
	if slices.Contains(semgrepArgs(trusted, "p", "d"), "--disable-nosem") || slices.Contains(gosecArgs(trusted), "-nosec") {
		t.Error("annotations ignorees sur un dossier de confiance")
	}
	if !slices.Contains(semgrepArgs(hostile, "p", "d"), "--disable-nosem") || !slices.Contains(gosecArgs(hostile), "-nosec") {
		t.Error("annotations respectees sur un depot tiers")
	}
}

// Avec -quiet, gosec ne dit rien d'un code qu'il n'a pas pu lire.
func TestGosecSansSilence(t *testing.T) {
	if slices.Contains(gosecArgs(context.Background()), "-quiet") {
		t.Error("gosec lance avec -quiet: ses erreurs de lecture seraient perdues")
	}
}

func TestSemgrepSeverity(t *testing.T) {
	for in, want := range map[string]finding.Severity{
		"CRITICAL": finding.SeverityCritical, "HIGH": finding.SeverityHigh, "ERROR": finding.SeverityHigh,
		"MEDIUM": finding.SeverityMedium, "WARNING": finding.SeverityMedium, "LOW": finding.SeverityLow,
		"INFO": finding.SeverityLow, "INVENTORY": finding.SeverityInfo,
		// Un niveau inconnu ne se range pas au plus bas.
		"NOUVEAU": finding.SeverityMedium,
	} {
		if got := semgrepSeverity(in); got != want {
			t.Errorf("%s = %s, attendu %s", in, got, want)
		}
	}
}

func TestCVSSSeverity(t *testing.T) {
	for in, want := range map[string]finding.Severity{
		"10": finding.SeverityCritical, "9.0": finding.SeverityCritical, "8.9": finding.SeverityHigh,
		"6.9": finding.SeverityMedium, "0.1": finding.SeverityLow,
	} {
		if got, ok := cvssSeverity(in); !ok || got != want {
			t.Errorf("%s = %s, attendu %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "0", "0.0", "11", "NaN", "haute"} {
		if _, ok := cvssSeverity(bad); ok {
			t.Errorf("note %q acceptee", bad)
		}
	}
}

// La note vient du groupe d'osv-scanner qui contient la vulnerabilite.
func TestOSVGraviteePubliee(t *testing.T) {
	fs, err := parseOSV([]byte(`{"results":[{"source":{"path":"requirements.txt"},"packages":[{"package":{"name":"jinja2","version":"2.4.1","ecosystem":"PyPI"},
"groups":[{"ids":["GHSA-a"],"max_severity":"9.8"},{"ids":["GHSA-b"],"max_severity":""}],
"vulnerabilities":[{"id":"GHSA-a","summary":"x"},{"id":"GHSA-b","summary":"y"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	publishedSeverity(fs)
	if fs[0].Severity != finding.SeverityCritical || fs[1].Severity != finding.SeverityMedium {
		t.Errorf("gravites = %s, %s, attendu critical, medium", fs[0].Severity, fs[1].Severity)
	}
}

// Non appelee, une faille critique descend d'un niveau. Appelee, elle garde sa
// note, que govulncheck ou osv-scanner ait ete retenu a la fusion.
func TestGraviteModuleeParLAppel(t *testing.T) {
	for tag, want := range map[string]finding.Severity{
		ContextNotCalled: finding.SeverityHigh, ContextCalled: finding.SeverityCritical,
	} {
		dep := &finding.Target{Type: "dependency", Identifier: "x@1"}
		refs := []finding.Reference{{Framework: "CVE", ID: "CVE-1"}}
		fs := dedupe([]finding.Finding{
			{ID: "osv", Severity: finding.SeverityMedium, Target: dep, References: refs, Evidence: []finding.Evidence{{Type: EvidenceCVSS, Data: "9.8"}}},
			{ID: "gvc", Severity: finding.SeverityMedium, Target: dep, References: refs, Evidence: []finding.Evidence{{Type: EvidenceEngine, Data: "govulncheck"}, {Type: EvidenceContext, Data: tag}}},
		})
		publishedSeverity(fs)
		if len(fs) != 1 || fs[0].Severity != want {
			t.Errorf("%s: %+v, attendu un constat %s", tag, fs, want)
		}
	}
}

// Rien du poste ne laisse un depot choisir d'ou vient le code telecharge, ni ne
// lui tend un jeton.
func TestHardenedEnvFermeLeReseau(t *testing.T) {
	env := hardenedEnv()
	for _, want := range []string{
		"GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOVCS=*:off", "GOENV=off", "GOAUTH=off",
		"GOPRIVATE=", "GONOPROXY=", "GONOSUMDB=", "GOINSECURE=", "GITHUB_TOKEN=", "GH_TOKEN=",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("environnement durci sans %q", want)
		}
	}
}
