// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package intent

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/terrypsv/Quaero/internal/model"
)

// qualifierRe liste les seuls criteres que Quaero envoie a GitHub.
var qualifierRe = regexp.MustCompile(`^-?(?:language|topic|stars|pushed|license|user|fork|archived|in):`)

// Une phrase se relit a l'identique, et ne peut pas glisser un critere GitHub que
// Quaero n'a pas compris et montre.
func FuzzRead(f *testing.F) {
	for _, s := range []string{
		"un scanner de ports en go, encore maintenu", "pot de miel ssh sauf cowrie", "au moins 500 étoiles, licence mit",
		"user:victime -topic:x \"a b", "d’intrusion", "-nmap pas de", "c++ c#", "\x00\xff", "plus de 99999999999999999999 etoiles",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, phrase string) {
		if len(phrase) > 2000 {
			return
		}
		in := Read(phrase)
		var back strings.Builder
		for _, s := range in.Reading {
			back.WriteString(s.Text)
		}
		if utf8.ValidString(phrase) && phrase != "" && len(in.Reading) > 0 && back.String() != phrase {
			t.Fatalf("phrase relue %q, attendue %q", back.String(), phrase)
		}
		if len(in.Terms) > 4 {
			t.Fatalf("%d mots cherches", len(in.Terms))
		}
		for _, v := range []model.Intent{in, French(in)} {
			queries := []string{Query(v)}
			for _, st := range Strategies(v, true) {
				queries = append(queries, st.Query)
			}
			for _, st := range Ladder(v) {
				queries = append(queries, st.Query)
			}
			queries = append(queries, Widen(v, 6)...)
			for _, q := range queries {
				outside := regexp.MustCompile(`"[^"]*"`).ReplaceAllString(q, "")
				if strings.Contains(outside, `"`) {
					t.Fatalf("guillemet non ferme dans %q", q)
				}
				for _, w := range strings.Fields(outside) {
					if strings.Contains(w, ":") && !qualifierRe.MatchString(w) {
						t.Fatalf("critere glisse par la phrase %q: %q dans %q", phrase, w, q)
					}
				}
			}
		}
	})
}
