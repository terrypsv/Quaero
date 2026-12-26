// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package codescan

import (
	"strconv"
	"strings"

	"github.com/terrypsv/Quaero/internal/finding"
)

// La gravite d'une vulnerabilite publiee vient de sa note CVSS, pas du moteur
// qui la rapporte. L'atteignabilite, que seul govulncheck mesure, la module:
// une faille dont le code fautif n'est jamais appele descend d'un niveau.
//
//	CVSS >= 9.0  critical
//	CVSS >= 7.0  high
//	CVSS >= 4.0  medium
//	CVSS >  0.0  low
//
// Sans note publiee, la regle d'avant reste: medium, high si le code fautif est
// appele. C'est le cas de la plupart des entrees de la base Go.

// EvidenceCVSS porte la note CVSS publiee d'une vulnerabilite.
const EvidenceCVSS = "cvss"

// cvssSeverity traduit une note en gravite, ou dit qu'elle ne se lit pas.
func cvssSeverity(score string) (finding.Severity, bool) {
	n, err := strconv.ParseFloat(strings.TrimSpace(score), 64)
	switch {
	case err != nil || !(n > 0 && n <= 10):
		return "", false
	case n >= 9:
		return finding.SeverityCritical, true
	case n >= 7:
		return finding.SeverityHigh, true
	case n >= 4:
		return finding.SeverityMedium, true
	}
	return finding.SeverityLow, true
}

// lowered rend la gravite juste en dessous.
func lowered(s finding.Severity) finding.Severity {
	switch s {
	case finding.SeverityCritical:
		return finding.SeverityHigh
	case finding.SeverityHigh:
		return finding.SeverityMedium
	}
	return finding.SeverityLow
}

// publishedSeverity applique la note publiee aux constats de dependances, une
// fois les moteurs d'accord fusionnes: la note vient d'osv-scanner, l'avis sur
// l'appel vient de govulncheck. La plus haute note l'emporte.
func publishedSeverity(fs []finding.Finding) {
	for i := range fs {
		f := &fs[i]
		var best finding.Severity
		for _, e := range f.Evidence {
			if e.Type != EvidenceCVSS {
				continue
			}
			if s, ok := cvssSeverity(e.Data); ok && severityRank(s) > severityRank(best) {
				best = s
			}
		}
		if best == "" {
			continue
		}
		if hasContext(*f, ContextNotCalled) && !hasContext(*f, ContextCalled) {
			best = lowered(best)
		}
		f.Severity = best
	}
}
