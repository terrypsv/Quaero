// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

// Package audit evalue la sante des depots correspondant a une requete et
// projette chaque verdict en constat au schema de constat partage, consommable
// par Acta. Il ne juge pas differemment de l'interface web: il reutilise la
// meme recherche, le meme classement et la meme notation de sante, et
// traduit le Health obtenu en fail, review ou pass.
package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/github"
	"github.com/terrypsv/Quaero/internal/model"
	"github.com/terrypsv/Quaero/internal/rank"
	"github.com/terrypsv/Quaero/internal/search"
)

// Searcher est la capacite de recherche dont l'audit a besoin. *github.Client la
// satisfait; les tests injectent un double, sans reseau.
type Searcher interface {
	Search(ctx context.Context, query string, limit, page int) ([]model.Repo, int, github.RateLimit, error)
}

// MaxLimit est le nombre de depots au-dela duquel GitHub ne rend plus rien.
const MaxLimit = 1000

// EvidenceRank porte le rang du depot dans la recherche: un rapport se trie par
// gravite, et perdrait sinon l'ordre de pertinence.
const EvidenceRank = "rang"

// Run lit une phrase, trouve les depots comme le fait l'interface, garde les
// limit premiers, evalue leur sante et emet le rapport.
func Run(ctx context.Context, s Searcher, phrase string, limit int, version string) (*finding.Report, error) {
	if limit < 1 || limit > MaxLimit {
		return nil, fmt.Errorf("nombre de depots a evaluer: de 1 a %d, pas %d", MaxLimit, limit)
	}
	found, err := gather(ctx, s, phrase, limit)
	if err != nil {
		return nil, fmt.Errorf("recherche: %w", err)
	}
	if len(found.Queries) == 0 {
		return nil, fmt.Errorf("aucun mot a chercher dans %q", phrase)
	}
	repos := found.Repos[:min(limit, len(found.Repos))]

	host, _ := os.Hostname()
	rep := finding.NewReport(
		finding.Tool{Name: "quaero", Version: version},
		host,
		map[string]any{
			"query":          phrase,
			"github_query":   found.Query,
			"github_queries": found.Queries,
			"evaluated":      len(repos),
			"total_matches":  found.Total,
		},
	)
	if len(found.Relaxed) > 0 {
		rep.Run.Context["desserrage"] = found.Relaxed
	}
	if found.Partial != nil {
		// Une liste arretee en route ne vaut pas une recherche complete: le
		// rapport le dit au lieu de passer pour elle.
		rep.Run.Context["recherche_partielle"] = found.Partial.Error()
	}

	for i, r := range repos {
		rep.Add(project(r, r.Health, i+1))
	}

	rep.Finish()
	return rep, nil
}

// gather cherche une page GitHub par formulation, comme l'interface au premier
// affichage, puis une de plus tant qu'il manque des depots, comme son bouton
// « charger la suite ». Les pages deja recues ne sont pas redemandees.
func gather(ctx context.Context, s Searcher, phrase string, limit int) (search.Outcome, error) {
	type answer struct {
		repos []model.Repo
		total int
		rate  github.RateLimit
	}
	known := map[string]answer{}
	fetch := func(ctx context.Context, query string, size, page int) ([]model.Repo, int, github.RateLimit, error) {
		key := fmt.Sprintf("%s\x00%d\x00%d", query, size, page)
		if a, ok := known[key]; ok {
			return a.repos, a.total, a.rate, nil
		}
		repos, total, rate, err := s.Search(ctx, query, size, page)
		if err == nil {
			known[key] = answer{repos, total, rate}
		}
		return repos, total, rate, err
	}
	for upto := 1; ; upto++ {
		asked := len(known)
		out, err := search.Run(ctx, fetch, search.Request{Phrase: phrase, Upto: upto})
		switch {
		case err != nil, ctx.Err() != nil:
			return out, errors.Join(err, ctx.Err())
		case len(out.Repos) >= limit, out.Partial != nil, len(known) == asked, out.Request.Upto < upto, len(out.Relaxed) > 0:
			return out, nil
		}
	}
}
func project(r model.Repo, h model.Health, position int) finding.Finding {
	severity, status := classify(r, h)

	f := finding.Finding{
		ID:          "QRO-" + token(r.FullName),
		Title:       healthTitle(h.Level) + ": " + r.FullName,
		Category:    "supply-chain",
		Severity:    severity,
		Status:      status,
		Target:      &finding.Target{Type: "repository", Identifier: r.FullName},
		Observed:    observed(r, h),
		Remediation: remediationFor(h.Level),
	}
	if r.URL != "" {
		f.Evidence = append(f.Evidence, finding.Evidence{Type: "url", Data: r.URL})
	}
	f.Evidence = append(f.Evidence, finding.Evidence{Type: EvidenceRank, Data: strconv.Itoa(position)})
	for _, n := range h.Notes {
		f.Evidence = append(f.Evidence, finding.Evidence{Type: "health", Data: n})
	}
	return f
}

// classify traduit un niveau de sante en gravite et statut. L'activite prime;
// une licence absente sur un depot par ailleurs sain reste un risque d'adoption,
// pas un echec franc.
func classify(r model.Repo, h model.Health) (finding.Severity, finding.Status) {
	switch h.Level {
	case rank.LevelAbandoned, rank.LevelArchived:
		return finding.SeverityHigh, finding.StatusFail
	case rank.LevelDormant:
		return finding.SeverityMedium, finding.StatusReview
	}
	if r.License == "" || r.License == "NOASSERTION" {
		return finding.SeverityLow, finding.StatusReview
	}
	return finding.SeverityInfo, finding.StatusPass
}

func healthTitle(level string) string {
	switch level {
	case rank.LevelHealthy:
		return "Depot sain"
	case rank.LevelCalm:
		return "Depot calme"
	case rank.LevelDormant:
		return "Depot dormant"
	case rank.LevelAbandoned:
		return "Depot abandonne"
	case rank.LevelArchived:
		return "Depot archive"
	default:
		return "Depot"
	}
}

func remediationFor(level string) string {
	switch level {
	case rank.LevelAbandoned, rank.LevelArchived:
		return "Ne pas adopter comme dependance active: chercher un fork maintenu ou une alternative."
	case rank.LevelDormant:
		return "Verifier si le projet est termine ou delaisse avant d'en dependre."
	default:
		return "Verifier la licence avant d'en dependre."
	}
}

func observed(r model.Repo, h model.Health) string {
	if h.DaysSincePush < 0 {
		return fmt.Sprintf("sante %s, derniere activite inconnue", h.Level)
	}
	return fmt.Sprintf("sante %s, dernier envoi il y a %d jour(s)", h.Level, h.DaysSincePush)
}

func token(full string) string {
	return strings.NewReplacer("/", "-", ".", "-", ":", "-", " ", "-").Replace(full)
}
