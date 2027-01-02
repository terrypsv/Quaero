// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Quaero/internal/codescan"
	"github.com/terrypsv/Quaero/internal/finding"
)

func TestSeuilDEchec(t *testing.T) {
	high := finding.Finding{ID: "QRO-A", Severity: finding.SeverityHigh}
	low := finding.Finding{ID: "QRO-B", Severity: finding.SeverityLow}
	inTest := finding.Finding{ID: "QRO-C", Severity: finding.SeverityCritical,
		Evidence: []finding.Evidence{{Type: codescan.EvidenceContext, Data: codescan.ContextTest}}}
	absent := finding.Finding{ID: "QRO-SCAN-ABSENT-semgrep", Severity: finding.SeverityInfo}
	failed := finding.Finding{ID: "QRO-SCAN-ERREUR-osv-scanner", Severity: finding.SeverityInfo}
	partial := finding.Finding{ID: "QRO-SCAN-PARTIEL-govulncheck", Severity: finding.SeverityInfo}
	for _, c := range []struct {
		name  string
		level finding.Severity
		fs    []finding.Finding
		want  int
	}{
		{"rien", finding.SeverityLow, nil, 0},
		{"sous le seuil", finding.SeverityHigh, []finding.Finding{low}, 0},
		{"au seuil", finding.SeverityHigh, []finding.Finding{low, high}, 1},
		{"au-dessus", finding.SeverityMedium, []finding.Finding{high}, 1},
		{"dans un test", finding.SeverityLow, []finding.Finding{inTest}, 0},
		{"moteur absent", finding.SeverityHigh, []finding.Finding{low, absent}, 2},
		{"moteur en panne", finding.SeverityHigh, []finding.Finding{failed}, 2},
		{"moteur absent et constat", finding.SeverityHigh, []finding.Finding{absent, high}, 1},
		{"moteur partiel", finding.SeverityHigh, []finding.Finding{partial}, 0},
	} {
		v := judge(&finding.Report{Findings: c.fs}, c.level)
		if v.code() != c.want {
			t.Errorf("%s: code %d, attendu %d (%s)", c.name, v.code(), c.want, v.line())
		}
	}
	if l := judge(&finding.Report{Findings: []finding.Finding{inTest, absent}}, finding.SeverityLow).line(); !strings.Contains(l, "1 de plus") || !strings.Contains(l, "semgrep") {
		t.Errorf("la ligne tait ce qui est ecarte: %s", l)
	}
}

// Une faute de frappe dans le seuil doit arreter la commande avant l'analyse:
// prise pour « aucun seuil », elle laisserait une CI verte.
func TestSeuilInconnuRefuse(t *testing.T) {
	code, err := runScan("dossier-absent", scanOutput{failOn: "hihg"}, time.Second, false)
	if code != 2 || err == nil || !strings.Contains(err.Error(), "hihg") {
		t.Errorf("code %d, erreur %v", code, err)
	}
	if s, err := parseThreshold("HIGH"); err != nil || s != finding.SeverityHigh {
		t.Errorf("HIGH lu %q, %v", s, err)
	}
}

func TestRapportsEcrits(t *testing.T) {
	dir := t.TempDir()
	rep := finding.NewReport(finding.Tool{Name: "quaero", Version: "1"}, "h", map[string]any{"cible": "x"})
	rep.Finish()
	o := scanOutput{json: filepath.Join(dir, "r.json"), sarif: filepath.Join(dir, "r.sarif")}
	if err := o.write(rep, true); err != nil {
		t.Fatal(err)
	}
	for p, key := range map[string]string{o.json: "schema_version", o.sarif: "runs"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil || doc[key] == nil {
			t.Errorf("%s: %v, %s absent", p, err, key)
		}
	}
}
