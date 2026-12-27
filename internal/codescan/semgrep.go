// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

package codescan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/terrypsv/Quaero/internal/finding"
)

// DefaultSemgrepConfig est le jeu de regles par defaut: la selection generale du
// registre semgrep, multi-langages, peu bruyante. La qualite d'un constat compte
// plus que leur nombre.
const DefaultSemgrepConfig = "p/default"

// Semgrep orchestre semgrep, un analyseur statique de motifs qui couvre la
// plupart des langages courants (Go, Python, JS/TS, Java, PHP, Ruby, C...). Il
// porte la couche "code ecrit ici" pour tout ce qui n'est pas Go, la ou gosec
// s'arrete au seul Go. C'est aussi le seul moteur capable de relever une faille
// encore inconnue: les autres ne retrouvent que des vulnerabilites publiees.
type Semgrep struct {
	// Bin est le nom ou chemin du binaire. Vide, "semgrep" est utilise.
	Bin string
	// Config est le jeu de regles. Vide, DefaultSemgrepConfig est utilise. Le
	// mode "auto" de semgrep est evite: il repose sur l'envoi de metriques.
	Config string
}

func (s Semgrep) bin() string {
	if s.Bin != "" {
		return s.Bin
	}
	return "semgrep"
}

func (s Semgrep) config() string {
	if s.Config != "" {
		return s.Config
	}
	return DefaultSemgrepConfig
}

// Name identifie l'analyseur.
func (Semgrep) Name() string { return "semgrep" }

// Available dit si le binaire est trouvable dans le PATH.
func (s Semgrep) Available() bool {
	_, err := resolveBin(s.bin())
	return err == nil
}

// Scan execute semgrep sur dir et normalise sa sortie.
func (s Semgrep) Scan(ctx context.Context, dir string) ([]finding.Finding, error) {
	bin, err := resolveBin(s.bin())
	if err != nil {
		return nil, err
	}
	// --metrics=off: par defaut semgrep envoie des metriques des que ses regles
	// viennent de son registre, dont une empreinte de l'adresse du projet. Quaero
	// n'envoie rien sur ce qu'il analyse.
	res, err := runTool(ctx, bin, dir, semgrepArgs(ctx, s.config(), dir)...)
	if err != nil {
		return nil, err
	}
	*noteOf(ctx) = semgrepNote(res.stdout)
	return interpretSemgrep(res)
}

// semgrepNote rend la version de semgrep et le nombre de fichiers lus.
func semgrepNote(raw []byte) EngineNote {
	var rep struct {
		Version string `json:"version"`
		semgrepReport
	}
	if json.Unmarshal(raw, &rep) != nil {
		return EngineNote{}
	}
	note := EngineNote{Version: rep.Version, Unread: len(rep.unreadFiles(""))}
	if rep.Paths != nil {
		note.Files = len(rep.Paths.Scanned)
	}
	return note
}

// semgrepArgs rend les arguments de semgrep. --verbose lui fait dire quels
// fichiers il a ecartes, et pourquoi il echoue: avec --quiet, une panne sortait
// sans un mot. Le JSON reste seul sur la sortie standard.
func semgrepArgs(ctx context.Context, config, dir string) []string {
	args := []string{"scan", "--config", config, "--metrics=off", "--json", "--verbose"}
	if untrusted(ctx) {
		args = append(args, "--disable-nosem")
	}
	return append(args, dir)
}

// interpretSemgrep lit le code de sortie avant le JSON. Sans --error, semgrep
// sort en 0 meme quand il trouve quelque chose; 1 est accepte par prudence,
// tout autre code est une panne.
func interpretSemgrep(res toolResult) ([]finding.Finding, error) {
	if err := res.accept(0, 1); err != nil {
		// Le journal detaille precede l'erreur: c'est sa fin qui la dit.
		if res.stderrTail != "" {
			return nil, fmt.Errorf("%s: code de sortie %d (...%s)", res.name, res.exitCode, res.stderrTail)
		}
		return nil, err
	}
	return parseSemgrepAt(res.stdout, res.root)
}

// --- Schema de la sortie semgrep --json ---

type semgrepReport struct {
	Results []semgrepResult `json:"results"`
	Errors  []struct {
		Path string `json:"path"`
	} `json:"errors"`
	// Paths manque dans les sorties d'anciennes versions: rien n'est alors
	// affirme sur ce qui a ete lu.
	Paths *struct {
		Scanned []string `json:"scanned"`
		Skipped []struct {
			Path   string `json:"path"`
			Reason string `json:"reason"`
		} `json:"skipped"`
	} `json:"paths"`
}

// skippedByChoice reconnait un fichier que semgrep ecarte d'office (tests,
// dependances, fichiers hors du langage), par opposition a un fichier qu'il
// n'a pas su lire.
func skippedByChoice(reason string) bool {
	switch reason {
	case "exceeded_size_limit", "analysis_failed_parser_or_internal_error", "too_many_matches",
		"minified", "insufficient_permissions":
		return false
	}
	return true
}

// unreadFiles rend, sans doublon, les fichiers que semgrep n'a pas su lire.
func (r semgrepReport) unreadFiles(root string) []string {
	var files []string
	for _, e := range r.Errors {
		if e.Path != "" {
			files = append(files, relTo(root, e.Path))
		}
	}
	if r.Paths != nil {
		for _, s := range r.Paths.Skipped {
			if !skippedByChoice(s.Reason) {
				files = append(files, relTo(root, s.Path))
			}
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}

// unread rend les constats sur ce que semgrep n'a pas analyse.
func (r semgrepReport) unread(root string) []finding.Finding {
	files := r.unreadFiles(root)
	switch {
	case len(files) > 0:
		return []finding.Finding{unreadFiles("semgrep", files)}
	case r.Paths != nil && len(r.Paths.Scanned) == 0:
		return []finding.Finding{nothingToCheck("semgrep", "aucun fichier a analyser",
			"Verifier que le dossier contient du code versionne, hors des tests et des dependances.")}
	}
	return nil
}

type semgrepResult struct {
	CheckID string       `json:"check_id"`
	Path    string       `json:"path"`
	Start   semgrepPos   `json:"start"`
	End     semgrepPos   `json:"end"`
	Extra   semgrepExtra `json:"extra"`
}

type semgrepPos struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

type semgrepExtra struct {
	// Fix est la correction que la regle propose pour la ligne, quand elle en
	// a une.
	Fix      string          `json:"fix"`
	Message  string          `json:"message"`
	Severity string          `json:"severity"`
	Lines    string          `json:"lines"`
	Metadata semgrepMetadata `json:"metadata"`
}

type semgrepMetadata struct {
	// CWE est tantot une chaine, tantot une liste de chaines selon la regle.
	CWE        json.RawMessage `json:"cwe"`
	References []string        `json:"references"`
}

func parseSemgrep(raw []byte) ([]finding.Finding, error) { return parseSemgrepAt(raw, "") }

// parseSemgrepAt lit la sortie de semgrep en ramenant chaque chemin sous root.
func parseSemgrepAt(raw []byte, root string) ([]finding.Finding, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var rep semgrepReport
	if err := json.Unmarshal(trimmed, &rep); err != nil {
		return nil, fmt.Errorf("sortie semgrep illisible: %w", err)
	}

	out := rep.unread(root)
	for _, r := range rep.Results {
		r.Path = relTo(root, r.Path)
		// Sans compte semgrep, les lignes signalees arrivent remplacees par
		// « requires login ». Quaero les relit dans le depot: c'est le code
		// que l'on doit voir, et ce qui distingue deux constats du meme fichier.
		if placeholderLines(r.Extra.Lines) {
			r.Extra.Lines = repoLines(root, r.Path, r.Start.Line, r.End.Line)
		}
		out = append(out, projectSemgrep(r))
	}
	return out, nil
}

func projectSemgrep(r semgrepResult) finding.Finding {
	loc := r.Path
	if r.Start.Line > 0 {
		loc = fmt.Sprintf("%s:%d", r.Path, r.Start.Line)
	}
	rule := shortRule(r.CheckID)

	out := finding.Finding{
		ID:          "QRO-SEMGREP-" + sanitize(rule) + "-" + sanitize(loc),
		Title:       rule + ": " + shortMessage(r.Extra.Message),
		Description: r.Extra.Message,
		Category:    Category,
		Severity:    semgrepSeverity(r.Extra.Severity),
		Status:      finding.StatusReview,
		Target:      &finding.Target{Type: "code", Identifier: loc},
		Observed:    firstLine(r.Extra.Message),
		Remediation: genericRemediation,
		Declared:    finding.Bool(false),
	}
	if !knownSemgrepLevel(r.Extra.Severity) {
		out.Observed += fmt.Sprintf(" (niveau semgrep inconnu: %q, range en moyenne)", r.Extra.Severity)
	}
	if code := strings.TrimSpace(r.Extra.Lines); code != "" {
		out.Evidence = append(out.Evidence, finding.Evidence{Type: "code", Data: code})
	}
	out.Evidence = append(out.Evidence, finding.Evidence{Type: "location", Data: loc})
	if fix := strings.TrimSpace(r.Extra.Fix); fix != "" {
		out.Evidence = append(out.Evidence, finding.Evidence{Type: EvidenceSuggestedFix, Data: fix})
	}
	// L'identifiant complet de la regle est celui qu'attend une annotation
	// nosemgrep: le titre n'en garde que la fin, lisible mais insuffisant.
	if r.CheckID != "" {
		out.Evidence = append(out.Evidence, finding.Evidence{Type: "rule", Data: r.CheckID})
	}
	for _, cwe := range cweList(r.Extra.Metadata.CWE) {
		out.References = append(out.References, finding.Reference{Framework: "CWE", ID: cwe})
	}
	return out
}

// semgrepSeverity traduit les deux echelles de semgrep, l'ancienne
// (ERROR/WARNING/INFO) et la nouvelle (CRITICAL a LOW), vers le schema. Un
// niveau inconnu, d'une version a venir, se range au milieu: au plus bas, il
// passerait inapercu.
func semgrepSeverity(s string) finding.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return finding.SeverityCritical
	case "ERROR", "HIGH":
		return finding.SeverityHigh
	case "INFO", "LOW":
		return finding.SeverityLow
	case "INVENTORY", "EXPERIMENT":
		return finding.SeverityInfo
	default:
		return finding.SeverityMedium
	}
}

// knownSemgrepLevel dit si semgrepSeverity connait ce niveau.
func knownSemgrepLevel(s string) bool {
	switch strings.ToUpper(s) {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "ERROR", "WARNING", "INFO", "INVENTORY", "EXPERIMENT":
		return true
	}
	return false
}

// cweList normalise le champ cwe, chaine ou liste, et en extrait les
// identifiants "CWE-nnn" tels qu'ils sont ecrits ("CWE-79: ..." garde "CWE-79").
func cweList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{cweID(one)}
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		out := make([]string, 0, len(many))
		for _, c := range many {
			out = append(out, cweID(c))
		}
		return out
	}
	return nil
}

func cweID(s string) string {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

// shortRule garde le dernier segment d'un check_id souvent tres long
// (ex. "python.lang.security.audit.dangerous-exec" -> "dangerous-exec").
func shortRule(id string) string {
	if i := strings.LastIndexByte(id, '.'); i >= 0 && i < len(id)-1 {
		return id[i+1:]
	}
	return id
}

// shortMessage garde la premiere phrase d'un message semgrep, souvent long de
// trois ou quatre phrases, pour un titre qui se lit d'un coup d'oeil. Le
// message entier reste dans la description.
func shortMessage(s string) string {
	s = firstLine(s)
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i+1]
	}
	const most = 110
	if len(s) <= most {
		return s
	}
	cut := strings.LastIndexByte(s[:most], ' ')
	if cut < most/2 {
		cut = most
		// Pas de coupe au milieu d'un caractere accentue.
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
	}
	return strings.TrimRight(s[:cut], " ,;:") + "..."
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

// placeholderLines reconnait des lignes que semgrep n'a pas rendues.
func placeholderLines(lines string) bool {
	t := strings.TrimSpace(lines)
	return t == "" || strings.EqualFold(t, "requires login")
}
