// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// Un depot tiers est une entree hostile avant meme d'etre analyse. Ce fichier
// borne ce que son clone peut couter, refuse un git trop ancien pour le lire
// sans risque, et retire les reglages par lesquels son auteur choisirait ce que
// les moteurs ne voient pas.

// Bornes d'un clone. Superficiel, meme le noyau Linux tient dessous.
const (
	cloneTimeout    = 10 * time.Minute
	cloneWatchEvery = 2 * time.Second
)

// Variables pour que les tests les abaissent.
var (
	maxCloneBytes int64 = 3 << 30
	maxCloneFiles       = 300000
)

// minGit est la premiere version ou un simple clone, sans sous-module, d'un
// depot hostile n'execute pas de code: avant elle, la lecture de
// .gitattributes debordait en memoire (CVE-2022-23521). Les failles suivantes
// de git demandent un clone recursif ou des liens symboliques, que Quaero ne
// demande jamais (cloneArgs).
var minGit = [3]int{2, 39, 1}

var gitVersionRe = regexp.MustCompile(`git version (\d+)\.(\d+)(?:\.(\d+))?`)

// parseGitVersion lit la sortie de git --version, suffixes de Windows et de
// macOS compris.
func parseGitVersion(out string) ([3]int, bool) {
	m := gitVersionRe.FindStringSubmatch(out)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		if m[i+1] == "" {
			continue
		}
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		v[i] = n
	}
	return v, true
}

// checkGit refuse un git trop ancien, ou dont la version ne se lit pas.
func checkGit(ctx context.Context, git string) error {
	// #nosec G204 -- git resolu par LookPath, argument fixe.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	out, err := exec.CommandContext(ctx, git, "--version").Output()
	if err != nil {
		return &cloneFailure{code: "git_illisible", msg: fmt.Sprintf("git --version a echoue (%v)", err)}
	}
	v, ok := parseGitVersion(string(out))
	if !ok {
		return &cloneFailure{code: "git_illisible", msg: "version de git illisible, clone refuse par prudence"}
	}
	for i := range v {
		if v[i] > minGit[i] {
			return nil
		}
		if v[i] < minGit[i] {
			return &cloneFailure{code: "git_ancien", msg: fmt.Sprintf(
				"git %d.%d.%d est trop ancien pour cloner un depot tiers sans risque. Installer git %d.%d.%d ou plus recent, ou analyser un dossier deja clone",
				v[0], v[1], v[2], minGit[0], minGit[1], minGit[2])}
		}
	}
	return nil
}

var (
	errCloneTooBig = &cloneFailure{code: "trop_grand", msg: "depot trop grand, clone arrete. L'analyser depuis un dossier deja clone"}
	errCloneSlow   = &cloneFailure{code: "clone_lent", msg: fmt.Sprintf("clone arrete apres %d minutes", int(cloneTimeout/time.Minute))}
)

// overLimits dit si dir depasse les bornes d'un clone. Les liens ne sont pas
// suivis, et une entree qui disparait pendant la lecture (git renomme ses
// fichiers temporaires) ne compte pas.
func overLimits(dir string) bool {
	var size int64
	files := 0
	over := false
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		files++
		if info, err := d.Info(); err == nil {
			size += info.Size()
		}
		if size > maxCloneBytes || files > maxCloneFiles {
			over = true
			return filepath.SkipAll
		}
		return nil
	})
	return over
}

// watchClone rend un contexte annule quand le clone dans dir depasse ses bornes
// de taille ou de duree, avec la raison pour cause. stop arrete la surveillance
// et attend sa fin: rien ne doit plus lire le dossier quand on l'efface.
func watchClone(ctx context.Context, dir string) (context.Context, func()) {
	timed, cancelTime := context.WithTimeoutCause(ctx, cloneTimeout, errCloneSlow)
	watched, cancel := context.WithCancelCause(timed)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(cloneWatchEvery)
		defer tick.Stop()
		for {
			select {
			case <-watched.Done():
				return
			case <-tick.C:
				if overLimits(dir) {
					cancel(errCloneTooBig)
					return
				}
			}
		}
	}()
	return watched, func() {
		cancel(nil)
		<-done
		cancelTime()
	}
}

// muzzles sont les fichiers par lesquels un depot dit aux moteurs quoi taire.
// Dans un projet a soi, ils gardent un tri deja fait. Dans un depot tiers,
// c'est l'audite qui choisirait ce que l'audit ne voit pas.
var muzzles = map[string]bool{".semgrepignore": true, "osv-scanner.toml": true}

// listMuzzles rend ceux d'un dossier local, qui n'est jamais modifie.
func listMuzzles(dir string) ([]string, error) { return walkMuzzles(dir, false) }

// removeMuzzles les retire d'un clone et rend leur chemin dans le depot, pour
// que le rapport le dise. Tout passe par os.Root: rien n'est efface hors du
// clone, meme si un dossier devient un lien pendant le parcours.
func removeMuzzles(dir string) ([]string, error) { return walkMuzzles(dir, true) }

func walkMuzzles(dir string, remove bool) ([]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var found []string
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == ".git":
			return fs.SkipDir
		case d.IsDir(), !muzzles[d.Name()]:
			return nil
		}
		if remove {
			if err := root.Remove(p); err != nil {
				return err
			}
		}
		found = append(found, p)
		return nil
	})
	return found, err
}
