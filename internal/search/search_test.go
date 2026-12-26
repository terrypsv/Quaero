// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package search

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/terrypsv/Quaero/internal/github"
	"github.com/terrypsv/Quaero/internal/model"
)

// Un mot ecarte l'est en entier: ecarter go n'ecarte pas google.
func TestExclusionMotEntier(t *testing.T) {
	r := model.Repo{Name: "hp", Description: "Honeypot for google cloud"}
	if mentions(r, []string{"go"}) {
		t.Error("go trouve dans google")
	}
	if !mentions(model.Repo{Name: "x", Description: "Enumerate Active Directory"}, []string{"active-directory"}) {
		t.Error("active-directory doit correspondre a Active Directory")
	}
}

// Les reglages absents ou hors bornes reviennent a ceux de l'interface.
func TestReglagesParDefaut(t *testing.T) {
	r := Request{Scope: "autre", Precision: "autre", Limit: 5000, Upto: 5000}.normalised()
	if r.Scope != ScopeEnglish || r.Precision != PrecisionDeep || r.Sort == "" || r.Limit != PageSize || r.Upto != 10 {
		t.Errorf("reglages = %+v", r)
	}
	if r := (Request{Limit: -1, Upto: -1}).normalised(); r.Limit != PageSize || r.Upto != 1 {
		t.Errorf("valeurs negatives gardees: %+v", r)
	}
}

// Un echec en route garde ce qui est trouve, et le dit.
func TestRechercheArreteeEnRoute(t *testing.T) {
	quota := errors.New("quota epuise")
	calls := 0
	fetch := func(context.Context, string, int, int) ([]model.Repo, int, github.RateLimit, error) {
		if calls++; calls > 2 {
			return nil, 0, github.RateLimit{}, quota
		}
		return []model.Repo{{FullName: "a/b", Name: "b"}}, 1, github.RateLimit{}, nil
	}
	out, err := Run(t.Context(), fetch, Request{Phrase: "scanner de secrets"})
	if err != nil || len(out.Repos) != 1 || !errors.Is(out.Partial, quota) {
		t.Errorf("err=%v depots=%d partiel=%v", err, len(out.Repos), out.Partial)
	}
}

// Quand la premiere requete echoue, l'erreur dit quand meme ce qui a ete
// demande.
func TestEchecCompletGardeLaRequete(t *testing.T) {
	fetch := func(context.Context, string, int, int) ([]model.Repo, int, github.RateLimit, error) {
		return nil, 0, github.RateLimit{}, errors.New("panne")
	}
	out, err := Run(t.Context(), fetch, Request{Phrase: "scanner de secrets"})
	if err == nil || !strings.Contains(out.Query, "secrets") {
		t.Errorf("err=%v requete=%q", err, out.Query)
	}
}
