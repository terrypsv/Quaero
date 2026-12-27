// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/terrypsv/Quaero/internal/codescan"
	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/github"
	"github.com/terrypsv/Quaero/internal/repo"
)

// resolveScanTarget transforme ce qui est passe a -scan en un dossier a
// analyser. Un dossier deja present sur le disque est analyse tel quel, en
// confiance. Sinon, une reference de depot GitHub est clonee dans un
// temporaire, analysee en mode non fiable, puis effacee.
//
// Un dossier local l'emporte sur une reference: "mon/projet" existant est lu
// sur le disque, pas clone depuis GitHub.
func resolveScanTarget(ctx context.Context, target string) (dir, label string, untrusted bool, cleanup func(), err error) {
	if info, statErr := os.Stat(target); statErr == nil && info.IsDir() {
		label = target
		if abs, absErr := filepath.Abs(target); absErr == nil {
			label = abs
		}
		return target, label, false, func() {}, nil
	}
	ref, ok := repo.Parse(target)
	if !ok {
		return "", "", false, func() {}, fmt.Errorf(
			"%q n'est ni un dossier local ni une reference de depot GitHub (owner/repo ou une URL github.com)", target)
	}
	fmt.Fprintf(os.Stderr, "clone de %s...\n", ref)
	cred := github.Resolve()
	tellNotices(cred.Notices)
	dir, cleanup, err = cloneRepo(ctx, ref, cred.Token)
	if err != nil {
		return "", "", false, func() {}, err
	}
	return dir, "github.com/" + ref.String(), true, cleanup, nil
}

// selectScanners choisit les moteurs selon ce que contient le depot. Semgrep et
// osv-scanner couvrent la plupart des langages et se declenchent partout; les
// moteurs specifiques a Go ne s'ajoutent que si le depot porte un module Go, a
// la racine ou plus bas, pour ne pas faire tourner un outil Go sur un projet
// qui ne l'est pas.
func selectScanners(dir string) []codescan.Scanner {
	scanners := []codescan.Scanner{
		codescan.Semgrep{},    // SAST multi-langages
		codescan.OSVScanner{}, // dependances vulnerables, tous ecosystemes
	}
	if mods, _ := codescan.GoModules(dir); len(mods) > 0 {
		scanners = append(scanners,
			codescan.Govulncheck{}, // dependances Go, avec atteignabilite
			codescan.Gosec{},       // motifs non surs propres a Go
		)
	}
	return scanners
}

// runScan analyse le code d'un depot *local* et emet un rapport au schema
// partage. Sans -scan-json, il affiche un resume lisible. Code 1 si au moins un
// constat est en fail, 0 sinon, 2 en cas d'erreur.
//
// Rappel porte par l'outil lui-meme: les constats sortent en "review", jamais
// confirmes. Confirmer une faille et la divulguer de facon coordonnee reste un
// acte humain, hors de l'outil.
//
// distrust analyse un dossier local comme un depot tiers.
func runScan(target, jsonPath string, timeout time.Duration, distrust bool) (int, error) {
	// Ctrl+C arrete les moteurs puis laisse le nettoyage se faire: sans cela,
	// le processus s'arreterait net et le clone resterait dans le temporaire.
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	// Apres le premier Ctrl+C, le second quitte tout de suite.
	go func() {
		<-ctx.Done()
		stop()
	}()
	dir, label, untrusted, cleanup, err := resolveScanTarget(ctx, target)
	if err != nil {
		if ctx.Err() != nil {
			return 2, errInterrupted
		}
		return 2, err
	}
	defer cleanup()
	muzzled, err := muzzlesOf(dir, untrusted)
	if err != nil {
		return 2, err
	}
	untrusted = untrusted || distrust

	// Les moteurs tournent sans rien afficher, parfois plusieurs minutes: la
	// ligne part avant, pour qu'un terminal muet ne passe pas pour un blocage.
	fmt.Printf("Analyse de %s en cours, %s au plus par moteur. Ctrl+C pour arreter.\n", label, minutes(timeout))
	opt := codescan.Options{Timeout: timeout, Untrusted: untrusted}
	rep, err := codescan.RunWith(ctx, dir, version, opt, selectScanners(dir)...)
	if ctx.Err() != nil {
		// Un scan interrompu ne rend pas de rapport: des moteurs coupes en
		// route passeraient pour un depot verifie.
		return 2, errInterrupted
	}
	if err != nil {
		return 2, err
	}
	// Le rapport nomme la cible par son depot, pas par le dossier temporaire du
	// clone, qui ne dit rien a personne.
	rep.Run.Context["cible"] = label
	stampMachine(rep)
	muzzled.stamp(rep)
	// Le commit analyse: un signalement doit dire quelle revision a ete lue,
	// le depot ayant pu changer entre le scan et l'envoi.
	if commit := headCommit(ctx, dir); commit != "" {
		rep.Run.Context["commit"] = commit
	}
	for _, line := range exclusionLines(muzzled, rep, untrusted) {
		fmt.Println(line)
	}
	if untrusted {
		fmt.Println("Depot tiers: environnement des moteurs durci. Pour du code douteux, scanner dans une machine jetable.")
	}

	fail, review, offProduct := 0, 0, 0
	for _, f := range rep.Findings {
		switch f.Status {
		case "fail":
			fail++
		case "review":
			review++
		}
		// Les etiquettes de pre-tri suivent le titre: elles disent ou regarder
		// d'abord, sans rien retirer de la liste.
		tags := codescan.Contexts(f)
		suffix := ""
		if len(tags) > 0 {
			suffix = " (" + strings.Join(tags, ", ") + ")"
		}
		for _, t := range tags {
			if codescan.OffProduct(t) {
				offProduct++
				break
			}
		}
		fmt.Printf("[%-8s %-6s] %-40s %s%s\n",
			strings.ToUpper(string(f.Severity)), string(f.Status), printable(f.ID), printable(f.Title), suffix)
	}
	fmt.Printf("\n%d constat(s): %d fail, %d review", len(rep.Findings), fail, review)
	if merged, _ := rep.Run.Context["doublons_fusionnes"].(int); merged > 0 {
		fmt.Printf(", %d doublon(s) entre moteurs fusionne(s)", merged)
	}
	fmt.Println()
	if line := enginesLine(rep); line != "" {
		fmt.Println(line)
	}
	if offProduct > 0 {
		fmt.Printf("Pre-tri: %d constat(s) dans des tests, des exemples, du code tiers ou genere, ou des dependances inutilisees.\n", offProduct)
	}
	// La bibliotheque standard est jugee pour le Go de cette machine, pas pour
	// celui que declare le go.mod: osv-scanner 2 ne rapporte plus le second.
	if v, _ := rep.Run.Context["go_compile"].(string); v != "" {
		fmt.Printf("Bibliotheque standard de Go jugee pour %s, la version qui compile ici, pas celle du go.mod.\n", v)
	}
	fmt.Println("Tous les constats sont a verifier manuellement avant toute declaration.")

	if jsonPath != "" {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return 2, err
		}
		// 0600: le rapport porte des chemins locaux et, pour -scan, le detail des
		// failles du code analyse. Il n'a pas a etre lisible par les autres comptes.
		if err := os.WriteFile(jsonPath, append(data, '\n'), 0o600); err != nil {
			return 2, err
		}
		fmt.Fprintf(os.Stderr, "rapport ecrit dans %s\n", jsonPath)
	}

	if fail > 0 {
		return 1, nil
	}
	return 0, nil
}

// muzzleReport porte les fichiers d'exclusion trouves dans la cible.
type muzzleReport struct {
	files []string
	// removed dit qu'ils ont ete retires avant l'analyse.
	removed bool
}

// muzzlesOf retire d'un clone les fichiers par lesquels le depot ferait taire
// les moteurs. Dans un dossier local, jamais modifie, il les nomme seulement.
func muzzlesOf(dir string, clone bool) (muzzleReport, error) {
	if !clone {
		// Une lecture en echec ne doit pas empecher l'analyse d'un dossier
		// de confiance: les moteurs diront ce qu'ils n'ont pas pu lire.
		files, _ := listMuzzles(dir)
		return muzzleReport{files: files}, nil
	}
	files, err := removeMuzzles(dir)
	if err != nil {
		return muzzleReport{}, fmt.Errorf("fichiers d'exclusion du depot non retires: %w", err)
	}
	return muzzleReport{files: files, removed: true}, nil
}

// stamp note dans le rapport les exclusions du depot, et ce qu'elles sont
// devenues: leur presence est deja une information.
func (m muzzleReport) stamp(rep *finding.Report) {
	switch {
	case len(m.files) == 0:
	case m.removed:
		rep.Run.Context["exclusions_ignorees"] = m.files
	default:
		rep.Run.Context["exclusions_respectees"] = m.files
	}
}

// exclusionLines dit a l'operateur ce que l'auteur du depot voulait taire.
func exclusionLines(m muzzleReport, rep *finding.Report, untrusted bool) []string {
	var out []string
	if len(m.files) > 0 {
		what := "respectes"
		if m.removed {
			what = "ignores"
		}
		out = append(out, fmt.Sprintf("Fichiers d'exclusion du depot, %s: %s", what, printable(strings.Join(m.files, ", "))))
	}
	if n, _ := rep.Run.Context["annotations_exclusion"].(int); n > 0 {
		what := "respectees"
		if untrusted {
			what = "ignorees"
		}
		least := ""
		if rep.Run.Context["annotations_exclusion_partiel"] != nil {
			least = " au moins"
		}
		out = append(out, fmt.Sprintf("Annotations d'exclusion dans le code, %s: %d%s", what, n, least))
	}
	return out
}

// printable remplace les caracteres de controle et de mise en forme invisible
// d'un texte venu d'un depot: une sequence d'echappement dans un nom de fichier
// pourrait sinon effacer des lignes du terminal ou en inverser le sens.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

var errInterrupted = errors.New("scan interrompu, aucun rapport ecrit")

// stopSignals arretent Quaero proprement: Ctrl+C, arret demande, terminal
// ferme. Les moteurs vivent dans leur propre groupe de processus (proctree):
// sans ce nettoyage, ils survivraient a Quaero avec le clone ouvert.
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// enginesLine dit, pour chaque moteur, sa version, son temps et ce qu'il a lu.
// Vide si aucun moteur n'a tourne.
func enginesLine(rep *finding.Report) string {
	d, _ := rep.Run.Context["durees_s"].(map[string]float64)
	notes, _ := rep.Run.Context["moteurs"].(map[string]codescan.EngineNote)
	if len(d) == 0 {
		return ""
	}
	names := make([]string, 0, len(d))
	for n := range d {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		note, part := notes[n], n
		if note.Version != "" {
			part += " " + printable(note.Version)
		}
		part += fmt.Sprintf(" %.1fs", d[n])
		if note.Files > 0 {
			part += fmt.Sprintf(" %d fichiers", note.Files)
		}
		parts = append(parts, part)
	}
	return "Moteurs: " + strings.Join(parts, ", ")
}

// minutes ecrit un delai pour un humain: « 15 min », « 90 s ». Zero ou moins
// vaut le delai par defaut des moteurs.
func minutes(d time.Duration) string {
	if d <= 0 {
		d = codescan.DefaultTimeout
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d min", int(d/time.Minute))
	}
	return fmt.Sprintf("%d s", int(d.Round(time.Second)/time.Second))
}
