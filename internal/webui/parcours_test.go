// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build navigateur

// Ces essais ouvrent l'interface dans un vrai navigateur et s'en servent comme
// un utilisateur:
//
//	go test -tags navigateur -run Parcours ./internal/webui

package webui

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/terrypsv/Quaero/internal/finding"
	"github.com/terrypsv/Quaero/internal/model"
	"github.com/terrypsv/Quaero/internal/reports"
	"github.com/terrypsv/Quaero/internal/triage"
)

// trap est ce qu'un depot hostile glisse dans ses textes.
const trap = `<img src=x onerror="window.pris=1"><script>window.pris=1</script>`

// site est un Quaero a l'ecoute, avec une recherche et une analyse factices.
type site struct {
	t       *testing.T
	addr    string
	token   string
	http    *http.Server
	quaero  *Server
	reports string
	release chan struct{}
	once    sync.Once
}

func startSite(t *testing.T) *site {
	t.Helper()
	token, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	s := &site{t: t, addr: "127.0.0.1:0", token: token, reports: t.TempDir(), release: make(chan struct{})}
	s.start()
	t.Cleanup(func() { s.finish(); s.stop() })
	return s
}

// start met Quaero a l'ecoute. Relance, il reprend la meme adresse.
func (s *site) start() {
	s.t.Helper()
	var ln net.Listener
	var err error
	for range 50 {
		if ln, err = net.Listen("tcp", s.addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		s.t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	s.quaero = &Server{
		Client: &fakeSearcher{total: 1, repos: []model.Repo{{
			FullName: "exemple/sonde", Owner: "exemple", Name: "sonde", Description: "port scanner " + trap,
			URL: "https://github.com/exemple/sonde", Language: "Go", Topics: []string{"scanner"}, Stars: 120,
			CreatedAt: time.Now().AddDate(-3, 0, 0), PushedAt: time.Now().AddDate(0, 0, -5),
		}}},
		Version: "essai", Addr: s.addr, Token: s.token, Scan: s.scan,
		Reports: &reports.Store{Dir: filepath.Join(s.reports, "rapports")},
		Triage:  &triage.Store{Path: filepath.Join(s.reports, "tri.json")},
	}
	s.http = &http.Server{Handler: s.quaero.Handler(), ReadHeaderTimeout: 5 * time.Second}
	srv := s.http
	go func() { _ = srv.Serve(ln) }()
}

func (s *site) stop() { _ = s.http.Close() }

// finish laisse l'analyse en cours aller a son terme.
func (s *site) finish() { s.once.Do(func() { close(s.release) }) }

func (s *site) scan(ctx context.Context, t ScanTarget, stage func(string)) (*finding.Report, error) {
	stage(StageClone)
	stage(StageAnalyse)
	select {
	case <-s.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return hostileReport("github.com/" + t.Label()), nil
}

func hostileReport(target string) *finding.Report {
	rep := finding.NewReport(finding.Tool{Name: "quaero", Version: "essai"}, "hote", map[string]any{
		"mode": "codescan", "cible": target, "scanners": []string{"semgrep"}, "durees_s": map[string]any{"semgrep": 1.5},
	})
	rep.Add(finding.Finding{
		ID: "QRO-SEMGREP-regle-x-a-go-12", Title: "Requete SQL construite " + trap, Description: "Texte " + trap,
		Category: "code", Severity: finding.SeverityHigh, Status: finding.StatusReview,
		Target:   &finding.Target{Type: "file", Identifier: "a.go:12"},
		Evidence: []finding.Evidence{{Type: "code", Data: "db.Query(q) // " + trap}},
		Declared: finding.Bool(false),
	})
	rep.Finish()
	return rep
}

// visit ouvre l'interface par son lien de session.
func (s *site) visit() *tab {
	s.t.Helper()
	b := openTab(s.t, startChrome(s.t))
	_, port, _ := net.SplitHostPort(s.addr)
	b.call("Page.navigate", map[string]any{"url": SessionURL(net.JoinHostPort(LocalName, port), s.token)})
	b.until("la page prete", `document.readyState === "complete" && document.querySelector("#version")?.innerText.includes("essai")`)
	if got, _ := b.eval("location.href").(string); strings.Contains(got, s.token) {
		s.t.Errorf("le jeton reste dans la barre d'adresse: %s", got)
	}
	return b
}

func (b *tab) audit(target string) {
	b.t.Helper()
	b.click("#tab-audit", "auditer")
	b.write("#cible", target)
	b.click("#analyser", "analyser")
}

func TestParcoursRecherche(t *testing.T) {
	b := startSite(t).visit()
	b.write("#q", "un scanner de ports en go")
	b.sees("#apercu", "Quaero cherchera")
	b.enter()
	b.sees("#out", "exemple/sonde")
	// Le texte piege s'affiche tel quel, il ne devient pas une image.
	b.sees("#out", "onerror")
	if n := b.eval(`document.querySelectorAll("#out img, #out script").length`); n != float64(0) {
		t.Errorf("%v element(s) venus du texte d'un depot", n)
	}
	b.clean()
}

func TestParcoursAudit(t *testing.T) {
	s := startSite(t)
	b := s.visit()
	b.click("#tab-audit", "auditer")
	b.click("#garder-ligne", "enregistrer")
	b.audit("exemple/sonde")
	b.sees("#audit .encours", "exemple/sonde")
	b.until("une seule analyse a la fois", `document.querySelector("#analyser").disabled`)
	s.finish()
	b.sees("#audit", "1 constat")
	b.sees("#audit [data-id]", "Requete SQL")
	b.sees("#audit", "a.go:12")

	// Enregistre a la fin, et range dans la liste.
	b.sees("#rapports-etat", "1")
	b.click("#rapports summary", "rapports")
	b.sees("#rapports-liste", "exemple/sonde")

	// Un faux positif quitte la liste principale, et le reste apres une
	// relecture de la page.
	b.click("#audit [data-tri=faux_positif]", "faux positif")
	b.until("le tri garde", `[...document.querySelectorAll("#audit [data-tri]")].every(e => e.getAttribute("data-tri") !== "faux_positif" || !e.offsetParent)`)
	b.call("Page.reload", nil)
	b.sees("#audit", "faux positif")
	b.clean()
}

func TestParcoursAnnulation(t *testing.T) {
	s := startSite(t)
	b := s.visit()
	b.audit("exemple/sonde")
	b.click("#annuler", "annuler")
	b.sees("#audit", "annulée")
	b.until("une nouvelle analyse possible", `!document.querySelector("#analyser").disabled`)
	b.audit("../secret")
	b.sees("#audit", "cible refusée")
	b.clean()
}

func TestParcoursImport(t *testing.T) {
	b := startSite(t).visit()
	b.click("#tab-audit", "auditer")
	b.click("#rapports summary", "rapports")
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	b.choose("#fichier-rapport", write("faux.json", []byte(`{"findings": 3`)))
	b.sees("#rapports-msg", "faux.json")
	b.sees("#rapports-msg", "n'est pas un rapport")

	// Un rapport d'un autre outil, qui ne nomme aucun moteur.
	rep := hostileReport("exemple/autre")
	delete(rep.Run.Context, "scanners")
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	file := write("rapport été.json", data)
	b.choose("#fichier-rapport", file)
	b.sees("#audit", "rapport importé")
	b.sees("#audit [data-id]", "Requete SQL")
	b.until("le refus precedent efface", `document.querySelector("#rapports-msg").hidden`)
	if n := b.eval(`document.querySelectorAll("#audit img, #audit script").length`); n != float64(0) {
		t.Errorf("%v element(s) venus du rapport", n)
	}

	b.choose("#fichier-rapport", file)
	b.sees("#audit", "déjà dans la liste")
	b.sees("#rapports-etat", "1")
	b.click("#audit [data-close-view]", "fermer")
	b.click("#rapports-liste [data-open-report]", "exemple/autre")
	b.sees("#audit [data-id]", "Requete SQL")
	b.click("#rapports-liste [data-del-report]", "supprimer")
	b.sees("#rapports-liste", "Aucun rapport")
	b.until("le rapport supprime referme", `!document.querySelector("#audit [data-id]")`)
	b.clean()
}

// Un onglet ouvert survit a une relance de Quaero, et se dit ferme quand la
// session a change.
func TestParcoursReprise(t *testing.T) {
	s := startSite(t)
	b := s.visit()
	s.stop()
	b.sees("#quaero-arrete", "Relance-le")
	s.start()
	if !s.quaero.WaitPresence(slow(10 * time.Second)) {
		t.Error("l'onglet ne s'est pas manifeste a la relance")
	}
	b.until("la ligne d'arret retiree", `!document.querySelector("#quaero-arrete")`)
	b.write("#q", "un scanner de ports")
	b.enter()
	b.sees("#out", "exemple/sonde")

	s.stop()
	b.sees("#quaero-arrete", "Relance-le")
	token, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	s.token = token
	s.start()
	b.sees("#session-perdue", "Session fermée")
	b.clean()
}

// Sur un ecran etroit, rien ne sort de la page, resultats compris.
func TestParcoursEcranEtroit(t *testing.T) {
	s := startSite(t)
	b := s.visit()
	b.size(360, 740)
	fits := func(where string) {
		t.Helper()
		if over := b.eval("document.documentElement.scrollWidth - innerWidth"); over.(float64) > 0 {
			t.Errorf("%s: la page depasse de %v px, a cause de %v", where, over, b.eval(`
				[...document.querySelectorAll("body *")].filter(e => e.offsetParent && e.getBoundingClientRect().right > innerWidth + 1)
				.slice(0, 5).map(e => e.tagName + "." + e.className + "#" + e.id).join(", ")`))
		}
	}
	fits("accueil")
	b.write("#q", "un scanner de ports")
	b.enter()
	b.sees("#out", "exemple/sonde")
	fits("recherche")
	s.finish()
	b.audit("exemple/sonde")
	b.sees("#audit [data-id]", "Requete SQL")
	fits("audit")
	b.clean()
}
