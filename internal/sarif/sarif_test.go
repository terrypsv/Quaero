// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package sarif

import (
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/finding"
)

func report(fs ...finding.Finding) *finding.Report {
	rep := finding.NewReport(finding.Tool{Name: "quaero", Version: "1.2.3"}, "poste-prive", map[string]any{
		"cible": "github.com/exemple/demo", "commit": strings.Repeat("a", 40),
	})
	for _, f := range fs {
		rep.Add(f)
	}
	rep.Finish()
	return rep
}

func encode(t *testing.T, rep *finding.Report, complete bool) (run, string) {
	t.Helper()
	raw, err := Encode(rep, complete)
	if err != nil {
		t.Fatal(err)
	}
	var l log
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	if l.Version != "2.1.0" || l.Schema == "" || len(l.Runs) != 1 {
		t.Fatalf("enveloppe: %+v", l)
	}
	return l.Runs[0], string(raw)
}

func code(id, rule, loc string, sev finding.Severity) finding.Finding {
	return finding.Finding{ID: id, Title: "Commande construite", Severity: sev, Status: finding.StatusReview,
		Target:     &finding.Target{Type: "code", Identifier: loc},
		References: []finding.Reference{{Framework: "CWE", ID: "CWE-78"}},
		Evidence:   []finding.Evidence{{Type: "rule", Data: rule}, {Type: "location", Data: loc}, {Type: "code", Data: "x"}}}
}

func TestConstatsEtRegles(t *testing.T) {
	r, raw := encode(t, report(
		code("QRO-A-1", "r.commande", "src/a b.go:12-14", finding.SeverityMedium),
		code("QRO-A-2", "r.commande", "src/c.go:3", finding.SeverityHigh),
		finding.Finding{ID: "QRO-OSV-1", Title: "Faille de lodash", Severity: finding.SeverityCritical, Status: finding.StatusReview,
			Target:     &finding.Target{Type: "dependency", Identifier: "lodash@4.17.15"},
			References: []finding.Reference{{Framework: "OSV", ID: "GHSA-35jh-r3h4-6jhm"}},
			Evidence:   []finding.Evidence{{Type: "manifest", Data: "web/package-lock.json"}, {Type: "url", Data: "http://non"}, {Type: "url", Data: "https://osv.dev/x"}}},
	), true)
	if len(r.Results) != 3 || len(r.Tool.Driver.Rules) != 2 {
		t.Fatalf("%d constats, %d regles", len(r.Results), len(r.Tool.Driver.Rules))
	}
	for _, res := range r.Results {
		if r.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("regle %d: %q et non %q", res.RuleIndex, r.Tool.Driver.Rules[res.RuleIndex].ID, res.RuleID)
		}
		if len(res.Fingerprints[fingerprintKey]) != 24 || len(res.Locations) != 1 {
			t.Errorf("%s: empreinte ou lieu manquant: %+v", res.RuleID, res)
		}
	}
	dep := r.Results[0]
	if dep.RuleID != "GHSA-35jh-r3h4-6jhm" || dep.Level != "error" || dep.Locations[0].Physical.Artifact.URI != "web/package-lock.json" {
		t.Errorf("dependance: %+v", dep)
	}
	if h := r.Tool.Driver.Rules[dep.RuleIndex].Help; h != "https://osv.dev/x" {
		t.Errorf("lien d'aide %q", h)
	}
	// La regle porte la pire de ses gravites, chaque constat garde la sienne.
	shared := r.Tool.Driver.Rules[r.Results[1].RuleIndex]
	if shared.Properties.Severity != "8.0" || strings.Join(shared.Properties.Tags, " ") != "security external/cwe/cwe-078" {
		t.Errorf("regle: %+v", shared)
	}
	last := r.Results[2]
	if last.Level != "warning" || last.Locations[0].Physical.Artifact.URI != "src/a%20b.go" || last.Locations[0].Physical.Region != (region{12, 14}) {
		t.Errorf("plage: %+v", last)
	}
	if len(r.Source) != 1 || r.Source[0].Repository != "https://github.com/exemple/demo" || r.Source[0].Revision == "" {
		t.Errorf("origine: %+v", r.Source)
	}
	if strings.Contains(raw, "poste-prive") {
		t.Error("le nom de la machine part avec le rapport")
	}
}

// L'empreinte ne suit pas le numero de ligne: GitHub reconnait une alerte deja
// vue quand du code est ajoute au-dessus.
func TestEmpreinteSansLigne(t *testing.T) {
	a, _ := encode(t, report(code("QRO-A-12", "r", "a.go:12", finding.SeverityLow)), true)
	b, _ := encode(t, report(code("QRO-A-40", "r", "a.go:40", finding.SeverityLow)), true)
	if x, y := a.Results[0].Fingerprints[fingerprintKey], b.Results[0].Fingerprints[fingerprintKey]; x != y {
		t.Errorf("%q devient %q", x, y)
	}
}

// Un moteur absent n'est pas une alerte sur le code, et ne se tait pas non plus.
func TestMoteurAbsent(t *testing.T) {
	r, _ := encode(t, report(
		finding.Finding{ID: "QRO-SCAN-ABSENT-gosec", Title: "Analyseur non disponible: gosec", Severity: finding.SeverityInfo, Status: finding.StatusReview},
		finding.Finding{ID: "QRO-SCAN-VIDE-osv-scanner", Title: "rien a verifier", Severity: finding.SeverityInfo, Status: finding.StatusReview},
	), false)
	if r.Results == nil || len(r.Results) != 0 || r.Invocation[0].OK || len(r.Invocation[0].Notifications) != 2 {
		t.Fatalf("%+v", r)
	}
	if n := r.Invocation[0].Notifications; n[0].Level != "error" || n[1].Level != "note" {
		t.Errorf("niveaux: %+v", n)
	}
}

func TestCheminsDuPosteEcartes(t *testing.T) {
	for _, p := range []string{`C:\Users\x\a.go`, "/home/x/a.go", "../a.go", "a/../../b.go", "..", "", `\\srv\x`, "file:x"} {
		if uri, ok := relative(p); ok {
			t.Errorf("%q ecrit %q", p, uri)
		}
	}
	if uri, ok := relative(`src\été.go`); !ok || uri != "src/%C3%A9t%C3%A9.go" {
		t.Errorf("chemin du depot: %q, %v", uri, ok)
	}
}

func FuzzEncode(f *testing.F) {
	f.Add("titre [x](javascript:1)", "a.go:12", "web/go.mod", "https://x/y")
	f.Add("", "C:/x:1", "../x", "%zz")
	f.Add("\xff", "a.go:99999999999999999999", "", "")
	f.Fuzz(func(t *testing.T, title, loc, manifest, link string) {
		rep := report(finding.Finding{ID: "QRO-A", Title: title, Description: link, Severity: finding.Severity(loc), Target: &finding.Target{Identifier: loc},
			Evidence: []finding.Evidence{{Type: "location", Data: loc}, {Type: "manifest", Data: manifest}, {Type: "url", Data: link}}})
		rep.Run.Context["cible"] = title
		r, _ := encode(t, rep, true)
		if strings.Contains(r.Results[0].Message.Text, "](") {
			t.Fatalf("lien actif: %q", r.Results[0].Message.Text)
		}
		for _, l := range r.Results[0].Locations {
			u := l.Physical.Artifact.URI
			if l.Physical.Region.Start < 1 || path.IsAbs(u) || strings.HasPrefix(u, "..") || strings.Contains(u, ":") && !strings.Contains(u, "/") {
				t.Fatalf("lieu %+v", l)
			}
		}
	})
}
