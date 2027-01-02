// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/terrypsv/Quaero/internal/codescan"
	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/sarif"
)

// scanOutput dit ou ecrire le rapport, et a partir de quelle gravite l'analyse
// fait echouer la commande.
type scanOutput struct {
	json   string
	sarif  string
	failOn string
}

// write ecrit les rapports demandes.
func (o scanOutput) write(rep *finding.Report, complete bool) error {
	if o.json != "" {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		if err := writePrivate(o.json, data); err != nil {
			return err
		}
	}
	if o.sarif != "" {
		data, err := sarif.Encode(rep, complete)
		if err != nil {
			return err
		}
		if err := writePrivate(o.sarif, data); err != nil {
			return err
		}
	}
	return nil
}

// writePrivate ecrit en 0600: un rapport porte des chemins locaux et le detail des
// failles du code analyse. Il n'a pas a etre lisible par les autres comptes.
func writePrivate(path string, data []byte) error {
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "rapport ecrit dans %s\n", path)
	return nil
}

// parseThreshold lit la gravite de -scan-fail-on. Vide, rien ne fait echouer.
func parseThreshold(s string) (finding.Severity, error) {
	switch sev := finding.Severity(strings.ToLower(s)); sev {
	case "", finding.SeverityLow, finding.SeverityMedium, finding.SeverityHigh, finding.SeverityCritical:
		return sev, nil
	}
	return "", fmt.Errorf("gravite %q inconnue pour -scan-fail-on: low, medium, high ou critical", s)
}

// verdict est ce que -scan-fail-on retient d'un rapport.
type verdict struct {
	threshold finding.Severity
	// reached compte les constats qui atteignent le seuil.
	reached int
	// aside compte ceux du seuil que le pre-tri range a part: tests, exemples,
	// code tiers, dependances inutilisees.
	aside int
	// missing nomme les moteurs absents ou en panne.
	missing []string
}

func judge(rep *finding.Report, threshold finding.Severity) verdict {
	v := verdict{threshold: threshold}
	for _, f := range rep.Findings {
		if name, ok := engineOf(f); ok {
			if !sarif.Ran(f) {
				v.missing = append(v.missing, name)
			}
			continue
		}
		if threshold == "" || threshold.Above(f.Severity) {
			continue
		}
		if offProduct(f) {
			v.aside++
		} else {
			v.reached++
		}
	}
	return v
}

// engineOf rend le moteur dont parle un constat « QRO-SCAN-<etat>-<moteur> ».
func engineOf(f finding.Finding) (string, bool) {
	rest, ok := strings.CutPrefix(f.ID, "QRO-SCAN-")
	if !ok {
		return "", false
	}
	_, name, _ := strings.Cut(rest, "-")
	return name, true
}

func offProduct(f finding.Finding) bool {
	for _, t := range codescan.Contexts(f) {
		if codescan.OffProduct(t) {
			return true
		}
	}
	return false
}

func (v verdict) complete() bool { return len(v.missing) == 0 }

// code rend 1 si un constat atteint le seuil, 2 si un moteur n'a pas tourne: un
// depot que personne n'a regarde ne doit pas passer pour un depot propre.
func (v verdict) code() int {
	switch {
	case v.reached > 0:
		return 1
	case !v.complete():
		return 2
	}
	return 0
}

func (v verdict) line() string {
	s := fmt.Sprintf("Seuil %s: %d constat(s) l'atteignent", v.threshold, v.reached)
	if v.aside > 0 {
		s += fmt.Sprintf(", %d de plus hors du code livre, non comptes", v.aside)
	}
	if !v.complete() {
		s += ". Analyse incomplete, moteur absent ou en panne: " + strings.Join(v.missing, ", ")
	}
	return s + fmt.Sprintf(". Code de sortie %d.", v.code())
}
