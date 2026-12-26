// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package search pose une phrase a GitHub et rend les depots classes.
//
// L'interface et -audit passent par ici: la meme phrase donne les memes depots,
// dans le meme ordre, quel que soit l'endroit ou elle est tapee. Le paquet ne
// connait ni HTTP ni console, et recoit de l'appelant la facon d'interroger
// GitHub, avec ou sans cache.
package search

import (
	"context"
	"slices"
	"strings"
	"unicode"

	"github.com/terrypsv/Quaero/internal/github"
	"github.com/terrypsv/Quaero/internal/intent"
	"github.com/terrypsv/Quaero/internal/model"
	"github.com/terrypsv/Quaero/internal/rank"
)

// Search scopes. English-only is the default because widening costs one API
// call per language variant, and making that automatic would quietly multiply
// everyone's quota consumption.
// French searches the words as typed, for projects described in French.
const (
	ScopeEnglish = "anglais"
	ScopeFrench  = "francais"
	ScopeWide    = "elargi"
)

// Precision modes. Deep is the default: the extra API calls buy agreement
// between independent formulations, which is the difference between a list
// that contains the answer somewhere and a list that starts with it.
const (
	PrecisionQuick = "rapide"
	PrecisionDeep  = "approfondie"
)

// PageSize is the number of repositories asked of GitHub per formulation and
// per page, the most the API hands out at once.
const PageSize = 100

// widenQueries borne les variantes de langue: le francais d'abord, puis les
// communautes les plus presentes sur GitHub.
const widenQueries = 6

// Fetch demande une page de resultats a GitHub, ou a un cache.
type Fetch func(ctx context.Context, query string, limit, page int) ([]model.Repo, int, github.RateLimit, error)

// Request est une question et la facon de la poser. Les champs vides valent les
// reglages par defaut de l'interface.
type Request struct {
	Phrase    string
	Scope     string
	Precision string
	Sort      string
	Filters   model.Filters
	// Limit est le nombre de depots par page GitHub, cent au plus.
	Limit int
	// Upto dit combien de pages GitHub de chaque formulation sont fusionnees et
	// classees d'un seul tenant.
	Upto int
}

// normalised complete la demande et la ramene dans ce que GitHub accepte.
func (r Request) normalised() Request {
	if r.Scope != ScopeWide && r.Scope != ScopeFrench {
		r.Scope = ScopeEnglish
	}
	if r.Precision != PrecisionQuick {
		r.Precision = PrecisionDeep
	}
	if r.Sort == "" {
		r.Sort = rank.SortRelevance
	}
	if r.Limit <= 0 || r.Limit > PageSize {
		r.Limit = PageSize
	}
	r.Upto = min(max(r.Upto, 1), github.MaxReachable(maxInt)/r.Limit)
	return r
}

const maxInt = int(^uint(0) >> 1)

// Outcome est la reponse a une question.
type Outcome struct {
	// Request est la demande telle qu'elle a ete appliquee.
	Request Request
	// Intent et Query sont ce qui a finalement ete cherche, desserrage compris.
	Intent model.Intent
	Query  string
	// Repos est la liste classee.
	Repos []model.Repo
	Total int
	Rate  github.RateLimit
	// Queries liste chaque requete envoyee.
	Queries []string
	// Strategies est le nombre de formulations, donc le cout d'une page de plus.
	Strategies int
	// Relaxed dit, dans l'ordre, les contraintes abandonnees pour trouver
	// quelque chose. Vide quand la demande exacte a repondu.
	Relaxed []string
	// Partial est l'echec qui a arrete la recherche en route. Ce qui avait deja
	// ete trouve reste, mais la liste n'est pas celle d'une recherche complete.
	Partial error
}

// Pages dit combien de pages GitHub accepte de rendre pour cette question.
func (o Outcome) Pages() int {
	return (github.MaxReachable(o.Total) + o.Request.Limit - 1) / o.Request.Limit
}

// Run lit la phrase, la pose de plusieurs facons, et classe ce qui revient. En
// cas d'erreur, Intent et Query disent quand meme ce qui a ete demande:
// deboguer une recherche qu'on ne voit pas tient de la devinette.
func Run(ctx context.Context, fetch Fetch, req Request) (Outcome, error) {
	req = req.normalised()
	in := intent.Read(req.Phrase)
	if req.Scope == ScopeFrench {
		in = intent.French(in)
	}
	in.Filters = req.Filters
	out := Outcome{Request: req, Intent: in, Query: intent.Query(in)}

	repos, err := out.ask(ctx, fetch)
	if err != nil {
		return out, err
	}
	if req.Scope == ScopeWide {
		repos = out.widen(ctx, fetch, repos)
	}
	if len(repos) == 0 && req.Upto == 1 {
		repos = out.relax(ctx, fetch)
	}
	out.Repos = rank.Score(repos, out.Intent, req.Sort)
	return out, nil
}

// ask pose chaque formulation de la question et fusionne les reponses.
//
// A repository returned by more than one of them is far more likely to be the
// answer than one that only surfaced in the general search, and that agreement
// cannot be observed from a single result list.
func (o *Outcome) ask(ctx context.Context, fetch Fetch) ([]model.Repo, error) {
	limit := o.Request.Limit
	strategies := intent.Strategies(o.Intent, o.Request.Precision == PrecisionDeep)
	o.Strategies = len(strategies)

	merged := map[string]*model.Repo{}
	var order []string
search:
	for _, st := range strategies {
		for p := 1; p <= o.Request.Upto; p++ {
			repos, total, rate, err := fetch(ctx, st.Query, limit, p)
			o.Rate = rate
			if err != nil {
				// The first failure is fatal; a later one just stops the
				// search, because partial results are still results.
				if len(o.Queries) == 0 {
					return nil, err
				}
				o.Partial = err
				break search
			}
			if p == 1 {
				o.Queries = append(o.Queries, st.Query)
			}
			if total > o.Total && !st.Wide {
				o.Total = total
			}
			for i := range repos {
				weight := st.Weight * place((p-1)*limit+i)
				key := repos[i].FullName
				existing, seen := merged[key]
				if !seen {
					copied := repos[i]
					copied.FoundBy = []string{st.Label}
					copied.Agreement = weight
					merged[key] = &copied
					order = append(order, key)
					continue
				}
				if p == 1 || !slices.Contains(existing.FoundBy, st.Label) {
					existing.FoundBy = append(existing.FoundBy, st.Label)
					existing.Agreement += weight
				}
			}
			// Une page incomplete est la derniere: en demander une autre
			// couterait une requete pour rien.
			if len(repos) < limit || p*limit >= github.MaxReachable(total) {
				break
			}
		}
	}

	out := make([]model.Repo, 0, len(order))
	for _, key := range order {
		out = append(out, *merged[key])
	}
	return keep(out, o.Intent), nil
}

// widen runs the same search with the head term written as other communities
// write it. A very large part of GitHub is described in Chinese, and a
// meaningful body of work in Russian, Japanese and Spanish; an English-only
// search excludes all of it without ever saying so.
func (o *Outcome) widen(ctx context.Context, fetch Fetch, repos []model.Repo) []model.Repo {
	seen := map[string]bool{}
	for _, r := range repos {
		seen[r.FullName] = true
	}
	for _, alt := range intent.Widen(o.Intent, widenQueries) {
		found, total, rate, err := fetch(ctx, alt, o.Request.Limit, 1)
		o.Rate = rate
		if err != nil {
			o.Partial = err
			break
		}
		o.Queries = append(o.Queries, alt)
		o.Total += total
		for _, r := range found {
			if seen[r.FullName] {
				continue
			}
			seen[r.FullName] = true
			r.FoundBy = []string{"autre langue"}
			r.Agreement = 1
			repos = append(repos, r)
		}
	}
	return keep(repos, o.Intent)
}

// relax desserre les contraintes une a une quand rien n'a ete trouve, et dit
// lesquelles. Une page vide est la pire reponse possible: elle ne distingue pas
// « n'existe pas » de « requete trop serree ».
func (o *Outcome) relax(ctx context.Context, fetch Fetch) []model.Repo {
	for _, step := range intent.Ladder(o.Intent) {
		found, total, rate, err := fetch(ctx, step.Query, o.Request.Limit, 1)
		o.Rate = rate
		if err != nil {
			o.Partial = err
			return nil
		}
		o.Relaxed = append(o.Relaxed, step.Reason)
		if total > 0 {
			o.Total, o.Query, o.Intent = total, step.Query, step.Intent
			o.Queries = append(o.Queries, step.Query)
			return keep(found, step.Intent)
		}
	}
	return nil
}

// place pese un depot selon son rang dans la reponse de GitHub, de deux pour le
// premier a un peu plus d'un pour les derniers. GitHub lit le README et les
// usages, que Quaero ne voit pas: fusionner les listes sans garder leur ordre
// jetait cette information.
func place(position int) float64 {
	return 1 + 1/(1+float64(position)/5)
}

// isList reports whether a repository is an "awesome" list: a page of links
// to tools rather than a tool.
func isList(r model.Repo) bool {
	if strings.HasPrefix(strings.ToLower(r.Name), "awesome") {
		return true
	}
	for _, t := range r.Topics {
		if t == "awesome" || t == "awesome-list" || t == "awesome-lists" {
			return true
		}
	}
	return false
}

// keep removes what the phrase or the filters asked to keep out. GitHub
// applies NOT to the queries that carry words, but the topic strategy has
// none, and a list can be named "awesome" without saying so in its topics.
// Checking the merged results here makes the exclusion hold whatever query
// found the repository.
func keep(repos []model.Repo, in model.Intent) []model.Repo {
	if len(in.Exclude) == 0 && !in.Filters.NoLists {
		return repos
	}
	out := make([]model.Repo, 0, len(repos))
	for _, r := range repos {
		if in.Filters.NoLists && isList(r) {
			continue
		}
		if mentions(r, in.Exclude) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// mentions reports whether a repository carries one of the words, in its
// name, description or topics, the fields GitHub searches by default. Whole
// words only, as GitHub matches them: excluding "go" must not exclude
// "google". Hyphens and spaces are treated alike, "active-directory" matches
// "Active Directory".
func mentions(r model.Repo, words []string) bool {
	if len(words) == 0 {
		return false
	}
	hay := flatWords(r.Name + " " + r.Description + " " + strings.Join(r.Topics, " "))
	for _, w := range words {
		if w = flatWords(w); w != "  " && strings.Contains(hay, w) {
			return true
		}
	}
	return false
}

// flatWords lowercases s and keeps its words, separated and surrounded by
// single spaces, so that a word can be looked for with its boundaries.
func flatWords(s string) string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '+' && r != '#'
	})
	return " " + strings.Join(fields, " ") + " "
}
