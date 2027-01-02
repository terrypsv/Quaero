// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package sarif écrit un rapport d'audit au format SARIF 2.1.0, celui que lisent
// le code scanning de GitHub et les éditeurs.
//
// Le rapport au schéma commun reste la source: SARIF n'en garde que ce qu'un
// lecteur sait montrer, une règle, un lieu, une gravité et une empreinte stable.
package sarif

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/triage"
)

const (
	schemaURL = "https://json.schemastore.org/sarif-2.1.0.json"
	homeURL   = "https://github.com/terrypsv/Quaero"
	// fingerprintKey nomme l'empreinte. Elle change si son calcul change, pour
	// que deux calculs ne se comparent jamais.
	fingerprintKey = "quaeroEmpreinte/v1"
	// enginePrefix distingue ce qu'un moteur n'a pas pu faire d'un constat.
	enginePrefix = "QRO-SCAN-"
)

type log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool       tool         `json:"tool"`
	Automation automation   `json:"automationDetails"`
	Invocation []invocation `json:"invocations"`
	Source     []source     `json:"versionControlProvenance,omitempty"`
	Results    []result     `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Home    string `json:"informationUri"`
	Rules   []rule `json:"rules"`
}

type automation struct {
	ID string `json:"id"`
}

type invocation struct {
	OK            bool           `json:"executionSuccessful"`
	Notifications []notification `json:"toolExecutionNotifications,omitempty"`
}

type notification struct {
	Level   string `json:"level"`
	Message text   `json:"message"`
}

type source struct {
	Repository string `json:"repositoryUri"`
	Revision   string `json:"revisionId,omitempty"`
}

type text struct {
	Text string `json:"text"`
}

type rule struct {
	ID         string         `json:"id"`
	Short      text           `json:"shortDescription"`
	Help       string         `json:"helpUri,omitempty"`
	Properties ruleProperties `json:"properties"`

	worst finding.Severity
}

type ruleProperties struct {
	Tags     []string `json:"tags"`
	Severity string   `json:"security-severity"`
}

type result struct {
	RuleID       string            `json:"ruleId"`
	RuleIndex    int               `json:"ruleIndex"`
	Level        string            `json:"level"`
	Message      text              `json:"message"`
	Locations    []location        `json:"locations,omitempty"`
	Fingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type location struct {
	Physical physical `json:"physicalLocation"`
}

type physical struct {
	Artifact artifact `json:"artifactLocation"`
	Region   region   `json:"region"`
}

type artifact struct {
	URI string `json:"uri"`
}

type region struct {
	Start int `json:"startLine"`
	End   int `json:"endLine,omitempty"`
}

// Encode rend le rapport en SARIF. complete dit si tous les moteurs ont fini.
func Encode(rep *finding.Report, complete bool) ([]byte, error) {
	r := run{
		Tool: tool{driver{Name: "Quaero", Version: rep.Tool.Version, Home: homeURL, Rules: []rule{}}},
		// La barre finale: un nom d'analyse, sans identifiant d'exécution.
		Automation: automation{"quaero/"},
		Invocation: []invocation{{OK: complete}},
		Source:     sourceOf(rep),
		Results:    []result{},
	}
	prints := triage.Fingerprints(rep)
	index := map[string]int{}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.ID, enginePrefix) {
			level := "note"
			if !Ran(f) {
				level = "error"
			}
			r.Invocation[0].Notifications = append(r.Invocation[0].Notifications,
				notification{level, text{plain(f.Title, f.Description)}})
			continue
		}
		id := triage.RuleID(f)
		i, known := index[id]
		if !known {
			i = len(r.Tool.Driver.Rules)
			index[id] = i
			r.Tool.Driver.Rules = append(r.Tool.Driver.Rules, ruleOf(id, f))
		}
		// La note se lit sur la règle: le pire de ses constats la donne.
		if ru := &r.Tool.Driver.Rules[i]; !known || f.Severity.Above(ru.worst) {
			ru.worst = f.Severity
			ru.Properties.Severity = score(f.Severity)
		}
		res := result{RuleID: id, RuleIndex: i, Level: level(f.Severity), Message: text{plain(f.Title, f.Description)}, Locations: places(f)}
		if p := prints[f.ID]; p != "" {
			res.Fingerprints = map[string]string{fingerprintKey: p}
		}
		r.Results = append(r.Results, res)
	}
	return json.MarshalIndent(log{schemaURL, "2.1.0", []run{r}}, "", "  ")
}

// Ran dit, pour un constat sur un moteur, si ce moteur a au moins tourné.
func Ran(f finding.Finding) bool {
	return !strings.HasPrefix(f.ID, enginePrefix+"ABSENT-") && !strings.HasPrefix(f.ID, enginePrefix+"ERREUR-")
}

func ruleOf(id string, f finding.Finding) rule {
	r := rule{ID: id, Short: text{plain(f.Title, "")}, Properties: ruleProperties{Tags: []string{"security"}}}
	seen := map[string]bool{}
	for _, ref := range f.References {
		if ref.Framework != "CWE" {
			continue
		}
		// La forme que GitHub reconnaît, « external/cwe/cwe-079 ».
		if m := cweNumber.FindString(ref.ID); m != "" {
			n, err := strconv.Atoi(m)
			if err != nil {
				continue
			}
			tag := "external/cwe/cwe-" + pad3(n)
			if !seen[tag] {
				seen[tag] = true
				r.Properties.Tags = append(r.Properties.Tags, tag)
			}
		}
	}
	for _, e := range f.Evidence {
		if u, err := url.Parse(e.Data); e.Type == "url" && err == nil && u.Scheme == "https" && u.Host != "" {
			r.Help = u.String()
			break
		}
	}
	return r
}

var cweNumber = regexp.MustCompile(`\d+`)

func pad3(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}

func level(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	}
	return "note"
}

// score rend une note au milieu de la gravité que GitHub en déduit. La gravité de
// Quaero peut être plus basse que la note publiée, quand le code fautif n'est
// jamais appelé: c'est elle qui compte.
func score(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "9.5"
	case finding.SeverityHigh:
		return "8.0"
	case finding.SeverityMedium:
		return "5.5"
	case finding.SeverityLow:
		return "2.0"
	}
	return "0.0"
}

// plain prépare un message. Il vient du dépôt analysé: un lecteur SARIF y lirait
// « [texte](adresse) » comme un lien, la forme est donc rompue.
func plain(title, description string) string {
	s := strings.TrimSpace(title)
	if d := strings.TrimSpace(description); d != "" && d != s {
		s += "\n\n" + d
	}
	if s == "" {
		s = "constat sans titre"
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "](", "] (")
}

var lined = regexp.MustCompile(`^(.+?):(\d+)(?:-(\d+))?$`)

// places rend les lieux d'un constat: la ligne signalée, sinon le manifeste qui
// déclare la dépendance.
func places(f finding.Finding) []location {
	var at []string
	for _, e := range f.Evidence {
		if e.Type == "location" {
			at = append(at, e.Data)
		}
	}
	if len(at) == 0 && f.Target != nil && lined.MatchString(f.Target.Identifier) {
		at = append(at, f.Target.Identifier)
	}
	if len(at) == 0 {
		for _, e := range f.Evidence {
			if e.Type == "manifest" {
				at = append(at, e.Data+":1")
			}
		}
	}
	var out []location
	seen := map[string]bool{}
	for _, a := range at {
		m := lined.FindStringSubmatch(a)
		if m == nil || seen[a] {
			continue
		}
		seen[a] = true
		uri, ok := relative(m[1])
		start, err := strconv.Atoi(m[2])
		if !ok || err != nil || start < 1 {
			continue
		}
		end, _ := strconv.Atoi(m[3])
		if end <= start {
			end = 0
		}
		out = append(out, location{physical{artifact{uri}, region{start, end}}})
	}
	return out
}

// relative rend l'adresse d'un fichier du dépôt. Un chemin qui en sort, ou un
// chemin complet du poste, n'est pas écrit: le rapport part souvent ailleurs.
func relative(p string) (string, bool) {
	p = strings.ReplaceAll(p, `\`, "/")
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(strings.SplitN(p, "/", 2)[0], ":") {
		return "", false
	}
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/"), true
}

var (
	repoRe   = regexp.MustCompile(`^github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
)

func sourceOf(rep *finding.Report) []source {
	target, _ := rep.Run.Context["cible"].(string)
	if !repoRe.MatchString(target) {
		return nil
	}
	s := source{Repository: "https://" + target}
	if c, _ := rep.Run.Context["commit"].(string); commitRe.MatchString(c) {
		s.Revision = c
	}
	return []source{s}
}
