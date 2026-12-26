// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Quaero/internal/audit"
	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/github"
	"github.com/terrypsv/Quaero/internal/model"
	"github.com/terrypsv/Quaero/internal/webui"
)

// githubSim repond comme GitHub: chaque requete a sa propre liste, stable, de
// size depots, rendue page par page. Les listes se recoupent en partie.
type githubSim struct {
	size  int
	empty func(query string) bool
	fail  int // l'appel a partir duquel tout echoue, zero pour jamais
	calls int
	pages int // la plus haute page demandee
}

var errQuota = errors.New("quota GitHub epuise")

func (g *githubSim) Search(ctx context.Context, query string, limit, page int) ([]model.Repo, int, github.RateLimit, error) {
	g.calls++
	g.pages = max(g.pages, page)
	if err := ctx.Err(); err != nil {
		return nil, 0, github.RateLimit{}, err
	}
	if g.fail > 0 && g.calls >= g.fail {
		return nil, 0, github.RateLimit{}, errQuota
	}
	if g.empty != nil && g.empty(query) {
		return nil, 0, github.RateLimit{}, nil
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(query))
	shift := int(h.Sum32() % 40)
	var out []model.Repo
	for i := (page - 1) * limit; i < min(page*limit, g.size); i++ {
		n := i + shift
		words := []string{"secrets", "scanner", "radio", "cowrie"}
		out = append(out, model.Repo{
			FullName: fmt.Sprintf("o/r%d", n), Owner: "o", Name: fmt.Sprintf("%s-r%d", words[n%4], n),
			Description: "a " + words[(n/3)%4] + " tool", Stars: (n * 37) % 900, License: "MIT",
			Language: "Go", PushedAt: time.Now().AddDate(0, 0, -(n*13)%900),
		})
	}
	return out, g.size, github.RateLimit{}, nil
}

// page rend la liste de l'interface pour une phrase, dans son ordre.
func page(t *testing.T, g *githubSim, phrase string, upto int) []string {
	t.Helper()
	const addr, token = "127.0.0.1:7777", "jeton-de-test"
	h := (&webui.Server{Client: g, Version: "test", Addr: addr, Token: token}).Handler()
	r := httptest.NewRequest(http.MethodGet, "/api/search?"+url.Values{"q": {phrase}, "upto": {strconv.Itoa(upto)}}.Encode(), nil)
	r.Host = addr
	r.Header.Set("X-Quaero-Session", token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var res model.Result
	if err := json.NewDecoder(w.Body).Decode(&res); err != nil || w.Code != http.StatusOK {
		t.Fatalf("code %d: %v", w.Code, err)
	}
	var out []string
	for _, repo := range res.Repos {
		out = append(out, repo.FullName)
	}
	return out
}

// ranked rend les depots d'un rapport dans l'ordre de la recherche.
func ranked(t *testing.T, rep *finding.Report) []string {
	t.Helper()
	pos := map[string]int{}
	var out []string
	for _, f := range rep.Findings {
		for _, e := range f.Evidence {
			if e.Type == audit.EvidenceRank {
				n, err := strconv.Atoi(e.Data)
				if err != nil {
					t.Fatal(err)
				}
				pos[f.Target.Identifier] = n
			}
		}
		out = append(out, f.Target.Identifier)
	}
	sort.Slice(out, func(i, j int) bool { return pos[out[i]] < pos[out[j]] })
	return out
}

// Le coeur de l'issue 89: la meme phrase donne les memes depots, dans le meme
// ordre, en ligne de commande et dans l'interface.
func TestAuditCommeLInterface(t *testing.T) {
	for _, phrase := range []string{
		"scanner de secrets en go, encore maintenu",
		"pot de miel ssh sauf cowrie",
		"secrets",
	} {
		want := page(t, &githubSim{size: 80}, phrase, 1)
		rep, err := audit.Run(t.Context(), &githubSim{size: 80}, phrase, 30, "test")
		if err != nil {
			t.Fatalf("%s: %v", phrase, err)
		}
		if got := ranked(t, rep); len(got) != 30 || !slices.Equal(got, want[:30]) {
			t.Errorf("%s:\naudit     %v\ninterface %v", phrase, got, want[:30])
		}
		if q, _ := rep.Run.Context["github_queries"].([]string); len(q) < 4 {
			t.Errorf("%s: requetes notees = %v", phrase, q)
		}
	}
}

// Au-dela d'une page, l'audit fait ce que fait « charger la suite ».
func TestAuditPlusieursPages(t *testing.T) {
	const phrase, limit = "scanner de secrets", 260
	g := &githubSim{size: 900}
	rep, err := audit.Run(t.Context(), g, phrase, limit, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != limit || g.pages < 2 {
		t.Fatalf("%d constats, page %d, attendu %d", len(rep.Findings), g.pages, limit)
	}
	want := page(t, &githubSim{size: 900}, phrase, g.pages)
	if got := ranked(t, rep); !slices.Equal(got, want[:limit]) {
		t.Error("ordre different de celui de l'interface apres la suite")
	}
	// Une page deja recue n'est pas redemandee: cinq formulations au plus par page.
	if g.calls > 5*g.pages {
		t.Errorf("%d requetes pour %d pages", g.calls, g.pages)
	}
}

func TestAuditLimiteRefusee(t *testing.T) {
	for _, limit := range []int{-1, 0, audit.MaxLimit + 1} {
		g := &githubSim{size: 5}
		if _, err := audit.Run(t.Context(), g, "secrets", limit, "test"); err == nil || g.calls != 0 {
			t.Errorf("limite %d: err=%v, %d requetes", limit, err, g.calls)
		}
	}
}

// Moins de depots que demande n'est pas une erreur, et la recherche s'arrete.
func TestAuditMoinsQueDemande(t *testing.T) {
	g := &githubSim{size: 3}
	rep, err := audit.Run(t.Context(), g, "secrets", 500, "test")
	if err != nil || len(rep.Findings) == 0 || g.pages != 1 {
		t.Errorf("err=%v page=%d", err, g.pages)
	}
}

func TestAuditDitLeDesserrage(t *testing.T) {
	g := &githubSim{size: 5, empty: func(q string) bool { return strings.Contains(q, "pushed:") }}
	rep, err := audit.Run(t.Context(), g, "secrets encore maintenu", 30, "test")
	if err != nil {
		t.Fatal(err)
	}
	relaxed, _ := rep.Run.Context["desserrage"].([]string)
	if len(relaxed) != 1 || !strings.Contains(relaxed[0], "fraîcheur") || len(rep.Findings) == 0 {
		t.Errorf("desserrage = %v, %d constats", relaxed, len(rep.Findings))
	}
}

func TestAuditDitUneRechercheIncomplete(t *testing.T) {
	rep, err := audit.Run(t.Context(), &githubSim{size: 50, fail: 3}, "scanner de secrets", 30, "test")
	if err != nil {
		t.Fatal(err)
	}
	if cut, _ := rep.Run.Context["recherche_partielle"].(string); !strings.Contains(cut, "quota") {
		t.Errorf("recherche_partielle = %q", cut)
	}
}

// Une interruption ne rend pas de rapport, meme si des depots etaient trouves.
func TestAuditInterrompu(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	g := &githubSim{size: 50}
	g.empty = func(string) bool {
		if g.calls == 2 {
			cancel()
		}
		return false
	}
	if rep, err := audit.Run(ctx, g, "scanner de secrets", 30, "test"); !errors.Is(err, context.Canceled) || rep != nil {
		t.Errorf("rapport=%v err=%v", rep != nil, err)
	}
}

func TestAuditSansMotAChercher(t *testing.T) {
	if _, err := audit.Run(t.Context(), &githubSim{size: 5}, "une bibliotheque", 30, "test"); err == nil {
		t.Error("une phrase sans mot a chercher doit le dire")
	}
}
