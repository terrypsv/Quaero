// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

package reports

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/terrypsv/Quaero/internal/advisory"
	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/triage"
)

// Markdown met un rapport en texte lisible sans Quaero: dans un editeur de
// texte tel quel, ou mis en forme par n'importe quel lecteur Markdown. Il range
// les constats comme la page: a verifier d'abord, puis les dependances, puis
// les sections repliees. decisions porte le tri deja fait, par constat, et
// peut etre nil. diff, s'il nomme une analyse precedente, dit ce qui a ete
// corrige depuis et marque ce qui est nouveau.
//
// Le texte vient du rapport, qui peut avoir ete importe: rien n'y est
// interprete, les champs sont recopies sur une ligne et les blocs de code sont
// clos par une cloture plus longue que ce qu'ils contiennent.
func Markdown(rep *finding.Report, decisions map[string]triage.Decision, diff *Diff, now time.Time) string {
	var b strings.Builder
	e := entryOf("", rep)
	fmt.Fprintf(&b, "# Rapport Quaero, %s\n\n", text(shortTarget(e.Target)))
	head := "Analyse de " + code(e.Target)
	if e.Commit != "" {
		head += ", commit " + line(short(e.Commit, 7))
	}
	if !e.Date.IsZero() {
		head += ", le " + e.Date.Local().Format("02/01/2006 à 15h04")
	}
	if e.Seconds > 0 {
		head += ", " + seconds(e.Seconds)
	}
	b.WriteString(head + ".\n\n")

	list := advisory.Candidates(rep)
	// Une dependance se range a part si toutes ses vulnerabilites sont sur un
	// module que rien n'importe, comme dans la page.
	unusedDep := map[string]bool{}
	for _, f := range list {
		if !published(f) {
			continue
		}
		name, _ := depName(f)
		all, seen := unusedDep[name]
		unusedDep[name] = (all || !seen) && contexts(f)["inutilise"]
	}
	var main, deps, essais, tiers, unused, faux []finding.Finding
	for _, f := range list {
		ctx := contexts(f)
		name, _ := depName(f)
		switch {
		case published(f) && unusedDep[name]:
			unused = append(unused, f)
		case published(f):
			deps = append(deps, f)
		case decisions[f.ID].State == triage.FalsePositive:
			faux = append(faux, f)
		case ctx["genere"]:
			tiers = append(tiers, f)
		case ctx["test"] || ctx["exemple"]:
			essais = append(essais, f)
		default:
			main = append(main, f)
		}
	}

	b.WriteString("## Résumé\n\n")
	b.WriteString(summary(list) + "\n\n")
	if eng := enginesLine(rep); eng != "" {
		b.WriteString(eng + "\n\n")
	}
	if ex := exclusionsLine(rep); ex != "" {
		b.WriteString(ex + "\n\n")
	}
	fresh := map[string]bool{}
	if diff != nil && diff.Previous != "" {
		for _, id := range diff.New {
			fresh[id] = true
		}
		writeDiff(&b, diff)
	}

	section := func(title, hint string, fs []finding.Finding, dep bool) {
		if len(fs) == 0 {
			return
		}
		// Le plus grave d'abord, dans l'ordre du rapport a gravite egale.
		sort.SliceStable(fs, func(i, j int) bool { return rank(fs[i].Severity) > rank(fs[j].Severity) })
		fmt.Fprintf(&b, "## %s (%d)\n\n", title, count(fs, dep))
		if hint != "" {
			b.WriteString(hint + "\n\n")
		}
		if dep {
			writeDeps(&b, fs, rep, fresh)
		} else {
			writeGroups(&b, fs, decisions, fresh)
		}
	}
	section("À vérifier", "", main, false)
	section("Dépendances", "Vulnérabilités déjà publiées. Une mise à jour de la dépendance, par une PR ordinaire, suffit.", deps, true)
	section("Tests et exemples", "Hors du logiciel livré, à regarder en dernier.", essais, false)
	section("Code tiers ou généré", "Livré, mais corrigé en amont ou par une nouvelle génération.", tiers, false)
	section("Dépendances inutilisées", "Requises par go.mod, importées par aucun paquet. go mod tidy les retire.", unused, true)
	section("Faux positifs", "Écartés à la main.", faux, false)

	fmt.Fprintf(&b, "---\n\nÀ vérifier à la main. Un constat non confirmé ne se signale pas.\nExporté par Quaero %s le %s.\n",
		line(rep.Tool.Version), now.Local().Format("02/01/2006 à 15h04"))
	return b.String()
}

// shortTarget rend le nom lisible d'une cible: owner/repo pour un depot GitHub,
// le dernier dossier pour un chemin.
func shortTarget(target string) string {
	t := strings.TrimSpace(target)
	if rest, ok := cutPrefixFold(t, "github.com/"); ok {
		return strings.Trim(rest, "/")
	}
	parts := strings.FieldsFunc(t, func(r rune) bool { return r == '/' || r == '\\' })
	if len(parts) == 0 {
		return "rapport"
	}
	return parts[len(parts)-1]
}

// ExportName rend le nom du fichier Markdown d'un rapport: le nom court de la
// cible et la date de l'analyse.
func ExportName(rep *finding.Report) string {
	e := entryOf("", rep)
	name := Slug(e.Target)
	if !e.Date.IsZero() {
		name += "_" + e.Date.Local().Format("2006-01-02_15h04")
	}
	return name + ".md"
}

var severityWords = map[finding.Severity]string{
	finding.SeverityCritical: "critique",
	finding.SeverityHigh:     "élevée",
	finding.SeverityMedium:   "moyenne",
	finding.SeverityLow:      "faible",
	finding.SeverityInfo:     "info",
}

var stateWords = map[triage.State]string{
	triage.Confirmed:     "confirmé",
	triage.Reported:      "signalé",
	triage.FalsePositive: "faux positif",
}

var contextWords = map[string]string{
	"test": "test", "exemple": "exemple", "genere": "généré ou tiers", "ci": "CI",
	"appele": "code fautif appelé", "non_appele": "code fautif non appelé", "inutilise": "inutilisée",
}

// writeGroups ecrit les constats de code regroupes par regle: la description
// une fois, puis chaque endroit avec son extrait et son tri. Neuf appels
// signales par la meme regle se lisent en un seul bloc.
func writeGroups(b *strings.Builder, fs []finding.Finding, decisions map[string]triage.Decision, fresh map[string]bool) {
	var order []string
	groups := map[string][]finding.Finding{}
	for _, f := range fs {
		if _, ok := groups[f.Title]; !ok {
			order = append(order, f.Title)
		}
		groups[f.Title] = append(groups[f.Title], f)
	}
	for _, title := range order {
		g := groups[title]
		first := g[0]
		sev := severityWords[first.Severity]
		if sev == "" {
			sev = string(first.Severity)
		}
		head := fmt.Sprintf("### [%s] %s", strings.ToUpper(sev), text(title))
		if len(g) > 1 {
			head = strings.TrimRight(head, ". ") + fmt.Sprintf(", %d endroits", len(g))
		}
		b.WriteString(head + "\n\n")
		if first.Description != "" && first.Description != first.Title {
			b.WriteString(text(first.Description) + "\n\n")
		}
		var about []string
		if rule := evidence(first, "rule"); len(rule) > 0 {
			about = append(about, "Règle "+code(rule[0]))
		}
		var refs []string
		for _, f := range g {
			for _, id := range refIDs(f) {
				if !contains(refs, id) {
					refs = append(refs, id)
				}
			}
		}
		if len(refs) > 0 {
			about = append(about, "références "+text(strings.Join(refs, ", ")))
		}
		if len(about) > 0 {
			line := strings.Join(about, ", ")
			b.WriteString(strings.ToUpper(line[:1]) + line[1:] + ".\n\n")
		}
		for _, f := range g {
			writePlace(b, f, decisions[f.ID], fresh[f.ID])
		}
		b.WriteString("\n")
		// Comment corriger, puis quand c'est un faux positif et comment le
		// dire dans le code. L'annotation peut changer d'un endroit a l'autre
		// selon les moteurs qui l'ont releve.
		if first.Remediation != "" {
			b.WriteString("**Corriger.** " + text(first.Remediation) + "\n\n")
		}
		var exceptions []string
		for _, f := range g {
			for _, x := range evidence(f, "exception") {
				if !contains(exceptions, x) {
					exceptions = append(exceptions, x)
				}
			}
		}
		for _, x := range exceptions {
			// Un endroit releve par un seul moteur a une annotation de moins:
			// celle qui sert aux deux suffit pour le groupe.
			if covered(x, exceptions) {
				continue
			}
			b.WriteString("**Faux positif** " + quoted(lowerFirst(x)) + "\n\n")
		}
	}
}

// covered dit qu'une autre exception du groupe dit deja x, avec une
// annotation de plus.
func covered(x string, all []string) bool {
	stem := strings.TrimSuffix(x, ".")
	for _, y := range all {
		if y != x && strings.HasPrefix(y, stem) {
			return true
		}
	}
	return false
}

// quoted ecrit un texte dont les annotations, entre « et », se lisent comme du
// code, et le reste comme un paragraphe.
func quoted(s string) string {
	var parts []string
	for {
		before, rest, found := strings.Cut(s, "« ")
		inside, after, closed := strings.Cut(rest, " »")
		if !found || !closed {
			break
		}
		parts = append(parts, text(before), code(inside))
		s = after
	}
	parts = append(parts, text(s))
	var out strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		if out.Len() > 0 && !strings.ContainsRune(".,;)", rune(p[0])) {
			out.WriteByte(' ')
		}
		out.WriteString(p)
	}
	return out.String()
}

// lowerFirst met en minuscule la premiere lettre, pour une phrase qui suit une
// etiquette.
func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

// writePlace ecrit un endroit signale: le fichier et la ligne, les moteurs,
// les etiquettes du pre-tri, le tri decide et l'extrait de code.
func writePlace(b *strings.Builder, f finding.Finding, d triage.Decision, fresh bool) {
	var where []string
	if f.Target != nil && f.Target.Identifier != "" {
		where = append(where, code(f.Target.Identifier))
	}
	if eng := evidence(f, "engine"); len(eng) > 0 {
		where = append(where, text(strings.Join(eng, ", ")))
	}
	for _, c := range evidence(f, "contexte") {
		if w := contextWords[c]; w != "" {
			where = append(where, w)
		}
	}
	if len(where) == 0 {
		where = append(where, text(f.ID))
	}
	if fresh {
		where = append(where, "nouveau")
	}
	item := "- " + strings.Join(where, ", ")
	if w := stateWords[d.State]; w != "" {
		item += ". " + strings.ToUpper(w[:1]) + w[1:]
		if d.Note != "" {
			item += ", " + text(d.Note)
		}
	}
	b.WriteString(item + "\n")
	if snippet := evidence(f, "code"); len(snippet) > 0 {
		indent(b, fence(snippet[0]))
	}
	if fix := evidence(f, "correctif"); len(fix) > 0 {
		b.WriteString("  Correction proposée par la règle,\n")
		indent(b, fence(fix[0]))
	}
}

// indent ecrit un bloc sous un element de liste.
func indent(b *strings.Builder, block string) {
	for _, l := range strings.Split(strings.TrimRight(block, "\n"), "\n") {
		b.WriteString("  " + l + "\n")
	}
}

// writeDeps regroupe les vulnerabilites publiees par dependance, comme la page.
func writeDeps(b *strings.Builder, fs []finding.Finding, rep *finding.Report, fresh map[string]bool) {
	type group struct {
		name     string
		versions []string
		list     []finding.Finding
	}
	var order []*group
	byName := map[string]*group{}
	for _, f := range fs {
		name, version := depName(f)
		g := byName[name]
		if g == nil {
			g = &group{name: name}
			byName[name] = g
			order = append(order, g)
		}
		if version != "" && !contains(g.versions, version) {
			g.versions = append(g.versions, version)
		}
		g.list = append(g.list, f)
	}
	goVersion, _ := rep.Run.Context["go_compile"].(string)
	for _, g := range order {
		n := len(g.list)
		plural := "s publiées"
		if n == 1 {
			plural = " publiée"
		}
		title := text(g.name)
		if len(g.versions) > 0 {
			title += " " + text(strings.Join(g.versions, ", "))
		}
		fmt.Fprintf(b, "### %s, %d vulnérabilité%s\n\n", title, n, plural)
		called, notCalled := false, false
		for _, f := range g.list {
			ctx := contexts(f)
			called = called || ctx["appele"]
			notCalled = notCalled || ctx["non_appele"]
			sev := severityWords[f.Severity]
			ids := refIDs(f)
			item := "- [" + sev + "] " + text(f.Title)
			if len(ids) > 0 {
				item += " (" + text(strings.Join(ids[:min(3, len(ids))], ", ")) + ")"
			}
			if fresh[f.ID] {
				item += ", nouveau"
			}
			b.WriteString(item + "\n")
		}
		b.WriteString("\n")
		switch {
		case called:
			b.WriteString("govulncheck trouve un appel au code fautif. Vérifier l'impact, puis proposer la mise à jour.\n\n")
		case notCalled:
			b.WriteString("govulncheck ne trouve aucun appel au code fautif. La mise à jour reste à faire, sans urgence.\n\n")
		}
		writeDepFix(b, g.name, g.list)
		if g.name == "stdlib" {
			s := "osv-scanner lit la version de Go écrite dans go.mod, pas celle qui compile."
			if goVersion != "" {
				s += " govulncheck a compilé avec " + text(goVersion) + "."
			}
			b.WriteString(s + "\n\n")
		}
	}
}

// writeDiff dit ce qui a change depuis l'analyse precedente, et liste ce qui
// a ete corrige depuis.
func writeDiff(b *strings.Builder, d *Diff) {
	b.WriteString("## Depuis l'analyse précédente\n\n")
	b.WriteString(DiffSummary(d) + "\n\n")
	for _, g := range d.Fixed {
		sev := severityWords[g.Severity]
		if sev == "" {
			sev = string(g.Severity)
		}
		item := "- [" + sev + "] " + text(g.Title)
		if g.Where != "" {
			item += ", " + code(g.Where)
		}
		if g.Dependency && len(g.Refs) > 0 {
			item += " (" + text(strings.Join(g.Refs[:min(3, len(g.Refs))], ", ")) + ")"
		}
		b.WriteString(item + "\n")
	}
	if len(d.Fixed) > 0 {
		b.WriteString("\n")
	}
}

// DiffSummary dit en une phrase ce qui a change depuis l'analyse precedente.
func DiffSummary(d *Diff) string {
	s := "Analyse du " + d.Since.Local().Format("02/01/2006 à 15h04")
	if d.Commit != "" {
		s += ", commit " + code(string([]rune(d.Commit)[:min(7, len([]rune(d.Commit)))]))
	}
	// Les constats inchanges ne se comptent pas: la page compte une
	// dependance pour toutes ses vulnerabilites, le suivi chaque
	// vulnerabilite, deux nombres qui ne se comparent pas.
	if len(d.Fixed) == 0 && len(d.New) == 0 {
		s += ". Rien de corrigé ni de nouveau."
	} else {
		s += ". " + frPlural(len(d.Fixed), "corrigé", "corrigés") + ", " + frPlural(len(d.New), "nouveau", "nouveaux") + "."
	}
	if d.Older {
		s += " Rapport d'une version antérieure de Quaero, qui rangeait autrement les constats, quelques-uns peuvent être comptés à tort."
	}
	if d.Uncompared > 0 {
		s += " " + frPlural(d.Uncompared, "constat non comparé", "constats non comparés") + ", " + text(strings.Join(d.Engines, ", ")) +
			map[bool]string{true: " n'a", false: " n'ont"}[len(d.Engines) == 1] + " pas tourné entièrement dans les deux analyses."
	}
	return s
}

// writeDepFix dit comment corriger une dependance, comme la page: la version
// qui corrige ses vulnerabilites et les commandes qui y passent. Deux copies
// sur deux branches ont chacune leur version cible. Sans version calculee, le
// conseil du rapport reste.
func writeDepFix(b *strings.Builder, name string, list []finding.Finding) {
	var targets, commands []string
	var old string
	unused, noFix := true, 0
	for _, f := range list {
		unused = unused && contexts(f)["inutilise"]
		for _, v := range evidence(f, "version_cible") {
			if !contains(targets, v) {
				targets = append(targets, v)
			}
		}
		for _, c := range evidence(f, "commande") {
			if !contains(commands, c) {
				commands = append(commands, c)
			}
		}
		if len(evidence(f, "sans_correctif")) > 0 && len(evidence(f, "corrige_en")) == 0 {
			noFix++
		}
		if old == "" {
			old = f.Remediation
		}
	}
	sort.SliceStable(targets, func(i, j int) bool { return byNumbers(targets[i], targets[j]) })
	run := func() {
		if len(commands) > 0 {
			b.WriteString(fence(strings.Join(commands, "\n")))
			b.WriteString("Quaero ne lance rien. À relire, puis à lancer à la racine du dépôt.\n\n")
		}
	}
	if unused {
		b.WriteString("**Corriger.** La retirer, aucun paquet ne l'importe.\n\n")
		var tidy []string
		for _, c := range commands {
			if strings.HasSuffix(c, " mod tidy") {
				tidy = append(tidy, c)
			}
		}
		commands = tidy
		run()
		return
	}
	what := "toutes ses vulnérabilités"
	if noFix > 0 {
		what = "celles qui ont un correctif"
	} else if len(list) == 1 {
		what = "sa vulnérabilité"
	}
	codes := make([]string, len(targets))
	for i, t := range targets {
		codes[i] = code(t)
	}
	switch {
	case name == "stdlib" && len(targets) > 0:
		b.WriteString("**Corriger.** Compiler les binaires publiés avec Go " + text(targets[len(targets)-1]) + " ou plus récent.\n\n")
	case len(targets) == 1:
		b.WriteString("**Corriger.** Passer à " + codes[0] + " ou plus récent, la version qui corrige " + what + ".\n\n")
	case len(targets) > 1:
		b.WriteString("**Corriger.** Passer à " + strings.Join(codes, " ou ") + " selon la version en place, ou plus récent. Chacune corrige " + what + " sur sa branche.\n\n")
	case len(commands) == 0 && noFix == 0 && old != "":
		b.WriteString("**Corriger.** " + text(old) + "\n\n")
	}
	run()
	if noFix > 0 {
		b.WriteString(fmt.Sprintf("%s sans version corrigée publiée. Si le code fautif est appelé, isoler ou remplacer la dépendance.\n\n",
			plural(noFix, "vulnérabilité", "vulnérabilités")))
	}
}

// byNumbers range deux versions par leurs nombres, pour l'affichage.
func byNumbers(a, b string) bool {
	x, y := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	num := func(parts []string, i int) int {
		if i >= len(parts) {
			return 0
		}
		end := 0
		for end < len(parts[i]) && parts[i][end] >= '0' && parts[i][end] <= '9' {
			end++
		}
		n, _ := strconv.Atoi(parts[i][:end])
		return n
	}
	for i := 0; i < max(len(x), len(y)); i++ {
		if p, q := num(x, i), num(y, i); p != q {
			return p < q
		}
	}
	return false
}

// summary compte comme la page: un element par constat de code, un par
// dependance.
func summary(list []finding.Finding) string {
	n := shownCount(list)
	if n == 0 {
		return "Rien relevé par les moteurs."
	}
	worst := map[string]finding.Severity{}
	var keys []string
	code := 0
	for _, f := range list {
		key := f.ID
		if published(f) {
			key, _ = depName(f)
			key = "dep:" + key
		} else {
			code++
		}
		prev, seen := worst[key]
		if !seen {
			keys = append(keys, key)
		}
		if !seen || rank(f.Severity) > rank(prev) {
			worst[key] = f.Severity
		}
	}
	bySev := map[finding.Severity]int{}
	for _, k := range keys {
		bySev[worst[k]]++
	}
	var parts []string
	for _, sev := range []finding.Severity{finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo} {
		if c := bySev[sev]; c > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", severityWords[sev], c))
		}
	}
	return plural(n, "constat", "constats") + ". Gravité " + strings.Join(parts, ", ") +
		fmt.Sprintf(". %d dans le code, %d %s.", code, n-code, map[bool]string{true: "dépendance", false: "dépendances"}[n-code == 1])
}

// exclusionsLine dit ce que l'auteur du depot demandait aux moteurs de taire, et
// si l'analyse en a tenu compte.
func exclusionsLine(rep *finding.Report) string {
	ctx := rep.Run.Context
	ignored, _ := ctx["non_fiable"].(bool)
	var parts []string
	if n, _ := ctx["annotations_exclusion"].(float64); n > 0 {
		word := frPlural(int(n), "annotation dans le code respectée", "annotations dans le code respectées")
		if ignored {
			word = frPlural(int(n), "annotation dans le code ignorée", "annotations dans le code ignorées")
		}
		if ctx["annotations_exclusion_partiel"] != nil {
			word = "au moins " + word
		}
		parts = append(parts, word)
	}
	for key, word := range map[string]string{"exclusions_ignorees": "ignorés", "exclusions_respectees": "respectés"} {
		files, _ := ctx[key].([]any)
		var names []string
		for _, f := range files {
			if s, _ := f.(string); s != "" {
				names = append(names, code(s))
			}
		}
		if len(names) > 0 {
			parts = append(parts, "fichiers "+strings.Join(names, ", ")+" "+word)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Exclusions demandées par le dépôt, " + strings.Join(parts, ", ") + "."
}

// enginesLine dit ce que chaque moteur a fait.
func enginesLine(rep *finding.Report) string {
	durations, _ := rep.Run.Context["durees_s"].(map[string]any)
	ran, _ := rep.Run.Context["scanners"].([]any)
	notes, _ := rep.Run.Context["moteurs"].(map[string]any)
	state := map[string]string{}
	for _, f := range rep.Findings {
		for prefix, word := range map[string]string{
			"QRO-SCAN-ABSENT-": "absent", "QRO-SCAN-ERREUR-": "en échec",
			"QRO-SCAN-VIDE-": "rien à lire", "QRO-SCAN-PARTIEL-": "en partie",
		} {
			if name, ok := strings.CutPrefix(f.ID, prefix); ok {
				state[name] = word
				if f.Observed != "" && word != "absent" {
					state[name] += ", " + line(f.Observed)
				}
			}
		}
	}
	var parts []string
	seen := map[string]bool{}
	for _, r := range ran {
		name, _ := r.(string)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		part := line(name)
		note, _ := notes[name].(map[string]any)
		if v, _ := note["version"].(string); v != "" {
			part += " " + line(v)
		}
		if d, ok := durations[name].(float64); ok {
			part += " " + seconds(d)
		}
		if n, _ := note["fichiers"].(float64); n > 0 {
			part += " sur " + frPlural(int(n), "fichier", "fichiers")
		}
		if st := state[name]; st != "" {
			part += " (" + st + ")"
		}
		parts = append(parts, part)
	}
	var rest []string
	for name, st := range state {
		if !seen[name] {
			rest = append(rest, line(name)+" ("+st+")")
		}
	}
	sort.Strings(rest)
	parts = append(parts, rest...)
	if len(parts) == 0 {
		return ""
	}
	return "Moteurs, " + strings.Join(parts, ", ") + "."
}

func count(fs []finding.Finding, dep bool) int {
	if !dep {
		return len(fs)
	}
	return shownCount(fs)
}

func depName(f finding.Finding) (string, string) {
	id := "?"
	if f.Target != nil && f.Target.Identifier != "" {
		id = f.Target.Identifier
	}
	at := strings.LastIndex(id, "@")
	if at <= 0 {
		return id, ""
	}
	v := id[at+1:]
	for _, p := range []string{"go", "v"} {
		if strings.HasPrefix(v, p) && len(v) > len(p) && v[len(p)] >= '0' && v[len(p)] <= '9' {
			v = v[len(p):]
		}
	}
	return id[:at], v
}

func contexts(f finding.Finding) map[string]bool {
	out := map[string]bool{}
	for _, c := range evidence(f, "contexte") {
		out[c] = true
	}
	return out
}

func evidence(f finding.Finding, kind string) []string {
	var out []string
	for _, e := range f.Evidence {
		if e.Type == kind && strings.TrimSpace(e.Data) != "" {
			out = append(out, strings.TrimSpace(e.Data))
		}
	}
	return out
}

func refIDs(f finding.Finding) []string {
	var out []string
	for _, r := range f.References {
		if r.ID != "" && !contains(out, r.ID) {
			out = append(out, r.ID)
		}
	}
	return out
}

func rank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 4
	case finding.SeverityHigh:
		return 3
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 1
	}
	return 0
}

// line ramene un champ sur une ligne: un retour a la ligne venu d'un rapport
// ne doit pas ouvrir un titre ou une liste dans le Markdown.
func line(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// text prepare un champ du rapport pour un paragraphe: sur une ligne, sans
// balise ni lien que lirait un afficheur Markdown, sans titre ni liste en tete.
// Un bout de code bien ferme le reste; un backtick seul est neutralise, sinon
// il s'associerait a celui d'un champ voisin et en ferait sortir le contenu.
func text(s string) string {
	s = line(s)
	var b strings.Builder
	for {
		before, rest, opened := strings.Cut(s, "`")
		inside, after, closed := strings.Cut(rest, "`")
		if !opened || !closed || inside == "" {
			break
		}
		b.WriteString(inert.Replace(before) + "`" + inside + "`")
		s = after
	}
	b.WriteString(inert.Replace(s))
	out := b.String()
	if out != "" && strings.ContainsRune("#>-+*|=~_", rune(out[0])) {
		return `\` + out
	}
	return numbered.ReplaceAllString(out, `$1\$2`)
}

var (
	// La barre oblique inverse d'abord: laissee telle quelle, elle annulerait
	// l'echappement du caractere qui la suit.
	inert = strings.NewReplacer(`\`, `\\`, "<", `\<`, "[", `\[`, "`", "\\`")
	// Un nombre en tete ouvrirait une liste numerotee.
	numbered = regexp.MustCompile(`^(\d+)([.)](?: |$))`)
)

// code met un champ dans un bout de code en ligne, qu'il ne peut pas fermer.
func code(s string) string {
	return "`" + strings.ReplaceAll(line(s), "`", "'") + "`"
}

// fence met du code dans un bloc dont la cloture est plus longue que toute
// suite de backticks qu'il contient: le code ne peut pas fermer le bloc.
func fence(code string) string {
	longest, run := 0, 0
	for _, r := range code {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	f := strings.Repeat("`", max(3, longest+1))
	return f + "\n" + strings.TrimRight(strings.ReplaceAll(code, "\r\n", "\n"), "\n") + "\n" + f + "\n\n"
}

func short(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func seconds(s float64) string {
	if s < 60 {
		out := strings.Replace(fmt.Sprintf("%.1f", math.Round(s*10)/10), ".", ",", 1)
		return strings.TrimSuffix(out, ",0") + " s"
	}
	return fmt.Sprintf("%d min %02d s", int(s)/60, int(s)%60)
}

// frPlural accorde a la francaise: le singulier jusqu'a un, zero compris.
func frPlural(n int, one, many string) string {
	if n <= 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
