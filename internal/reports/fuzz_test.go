// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package reports

import (
	"strings"
	"testing"
	"time"
)

// escaped dit si le caractere a la position i est neutralise: precede d'un nombre
// impair de barres obliques inverses.
func escaped(s string, i int) bool {
	n := 0
	for i--; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// Un champ d'un rapport ne peut ouvrir ni balise, ni lien, ni bloc.
func FuzzText(f *testing.F) {
	for _, s := range []string{`<script>`, `\<script>`, `\\<b>`, "[x](javascript:1)", `\[x](y)`, "~~~", "# t", "___", "- a", "> b", "```", "1. a", "| a |", "seul ` ici", "`a``<b>`", "\\`a`", "``a`"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := text(s)
		if strings.ContainsAny(out, "\n\r") {
			t.Fatalf("%q sur plusieurs lignes: %q", s, out)
		}
		inCode := false
		for i := range len(out) {
			if out[i] == '`' && (inCode || !escaped(out, i)) {
				inCode = !inCode
			}
			if inCode {
				continue
			}
			if (out[i] == '<' || out[i] == '[') && !escaped(out, i) {
				t.Fatalf("%q laisse %q actif: %q", s, out[i], out)
			}
		}
		if inCode {
			t.Fatalf("%q laisse un bout de code ouvert: %q", s, out)
		}
		if out != "" && strings.ContainsRune("#>-+*|=~_", rune(out[0])) {
			t.Fatalf("%q ouvre un bloc: %q", s, out)
		}
		if c := code(s); strings.Count(c, "`") != 2 || strings.Contains(c, "\n") {
			t.Fatalf("%q sort de son code en ligne: %q", s, c)
		}
	})
}

// Un rapport importe est une donnee hostile: le lire, le ranger, le relire et
// l'exporter ne doit rien casser.
func FuzzImport(f *testing.F) {
	f.Add([]byte(`{"schema_version":"1.0","tool":{"name":"quaero","version":"1"},"run":{"id":"a","finished_at":"2026-01-02T03:04:05Z","context":{"cible":"../../x","scanners":["semgrep",1],"durees_s":{"semgrep":"x"},"moteurs":{"semgrep":[]}}},"findings":[{"id":"A","title":"<img onerror=x>","severity":"zut","status":"review","target":{"type":"dependency","identifier":"a@1"},"evidence":[{"type":"code","data":"` + "```" + `"}]}]}`))
	f.Add([]byte(`{"schema_version":"1.0","tool":{"name":"q"},"findings":[]}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s := &Store{Dir: t.TempDir()}
		e, _, err := s.Import(raw)
		if err != nil {
			return
		}
		if !ValidID(e.ID) {
			t.Fatalf("nom de fichier invalide: %q", e.ID)
		}
		rep, err := s.Load(e.ID)
		if err != nil {
			t.Fatalf("rapport importe illisible: %v", err)
		}
		_ = Markdown(rep, nil, Compare("x", rep, rep), time.Now())
		if name := ExportName(rep); strings.ContainsAny(name, "/\\:\x00\r\n\"") || strings.HasPrefix(name, ".") {
			t.Fatalf("nom d'export dangereux: %q", name)
		}
	})
}
