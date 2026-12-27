// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/terrypsv/Quaero/internal/github"
)

// stdinToken est la valeur de -save-token qui fait lire le jeton sur l'entree
// standard. Sur la ligne de commande, il resterait dans l'historique du
// terminal et se lirait dans la liste des processus.
const stdinToken = "-"

// maxTokenLine borne la ligne lue: un jeton tient largement dedans.
const maxTokenLine = 4096

// readToken lit la premiere ligne de r. PowerShell peut y placer une marque
// d'ordre des octets.
func readToken(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, maxTokenLine)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if line == "" {
		return "", errors.New("aucun jeton recu sur l'entree standard")
	}
	return line, nil
}

// runSaveToken range le jeton, dit ou, et previent s'il permet trop. Sans
// reseau, le jeton est range quand meme: seule la verification manque.
func runSaveToken(value string) error {
	if value == stdinToken {
		if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprintln(os.Stderr, "Colle le jeton puis Entree:")
		}
		token, err := readToken(os.Stdin)
		if err != nil {
			return err
		}
		value = token
	} else {
		fmt.Fprintln(os.Stderr, "attention: ce jeton reste dans l'historique du terminal. La prochaine fois: quaero -save-token -")
	}
	value = strings.TrimSpace(value)

	client, err := github.New()
	if err != nil {
		return err
	}
	client.Token = value
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scopes, checkErr := client.CheckToken(ctx)
	if errors.Is(checkErr, github.ErrTokenRefused) {
		return fmt.Errorf("%w. Rien n'est enregistre", checkErr)
	}

	saved, err := github.SaveToken(value)
	if err != nil {
		return err
	}
	fmt.Printf("jeton enregistre dans %s\n", saved.Where)
	if w := saved.PlainWarning(); w != "" {
		fmt.Fprintln(os.Stderr, "attention: "+w)
	}
	if checkErr != nil {
		fmt.Fprintf(os.Stderr, "jeton non verifie (%v)\n", checkErr)
	}
	if w := github.ScopeWarning(scopes); w != "" {
		fmt.Fprintln(os.Stderr, "attention: "+w)
	}
	fmt.Println("Il sera utilise automatiquement aux prochains demarrages.")
	return nil
}

// tellNotices affiche ce que la lecture du jeton a appris.
func tellNotices(notices []string) {
	for _, n := range notices {
		fmt.Fprintln(os.Stderr, n)
	}
}

// warnScopes previent, sans retarder le demarrage, qu'un jeton permet trop.
func warnScopes(client *github.Client) {
	if client.Anonymous() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Un refus se dira a la premiere recherche, avec la source du jeton.
		if scopes, err := client.CheckToken(ctx); err == nil {
			if w := github.ScopeWarning(scopes); w != "" {
				fmt.Fprintln(os.Stderr, "attention: "+w)
			}
		}
	}()
}
