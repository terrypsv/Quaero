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
	"strings"

	"github.com/terrypsv/Quaero/internal/audit"
	"github.com/terrypsv/Quaero/internal/github"
	"github.com/terrypsv/Quaero/internal/intent"
)

var errAuditInterrupted = errors.New("audit interrompu, aucun rapport ecrit")

// runAudit evalue la sante des depots d'une requete et emet un rapport au schema
// partage. Sans -audit-json, il affiche un resume lisible. Code 1 si au moins un
// depot est en fail, 0 sinon, 2 en cas d'erreur.
func runAudit(phrase string, limit int, jsonPath string) (int, error) {
	client, err := github.New()
	if err != nil {
		return 2, err
	}

	tellNotices(client.Notices)

	// Ctrl+C arrete la requete en cours, et le second quitte tout de suite.
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()
	rep, err := audit.Run(ctx, client, phrase, limit, version)
	if ctx.Err() != nil {
		return 2, errAuditInterrupted
	}
	if err != nil {
		return 2, err
	}

	if relaxed, _ := rep.Run.Context["desserrage"].([]string); len(relaxed) > 0 {
		fmt.Println(intent.Describe(relaxed))
	}
	if cut, _ := rep.Run.Context["recherche_partielle"].(string); cut != "" {
		fmt.Fprintf(os.Stderr, "attention: recherche incomplete, la liste peut differer de celle de l'interface (%s)\n", printable(cut))
	}

	fail, review := 0, 0
	for _, f := range rep.Findings {
		switch f.Status {
		case "fail":
			fail++
		case "review":
			review++
		}
		fmt.Printf("[%-8s %-6s] %-30s %s\n",
			strings.ToUpper(string(f.Severity)), string(f.Status), printable(f.ID), printable(f.Title))
	}
	fmt.Printf("\n%d depot(s) evalue(s): %d fail, %d review\n", len(rep.Findings), fail, review)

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
