// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package repo

import (
	"net/url"
	"strings"
	"testing"
)

// Ce qui est accepte devient une adresse passee a git: elle doit rester chez
// GitHub, avec deux segments, sans rien d'une option.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"a/b", "https://github.com/a/b.git", "git@github.com:a/b", "http://www.GitHub.com/a/b/", "-x/y", "a/..", "a/b?c", "a/bb.git.git", "a/bb.GIT", "https://github.com@evil/a/b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ref, ok := Parse(s)
		if !ok {
			return
		}
		u, err := url.Parse(ref.CloneURL())
		if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("%q donne %q", s, ref.CloneURL())
		}
		if parts := strings.Split(strings.Trim(u.Path, "/"), "/"); len(parts) != 2 || strings.HasPrefix(ref.Owner, "-") || strings.Trim(ref.Name, ".") == "" {
			t.Fatalf("%q donne %q", s, ref.CloneURL())
		}
		if again, ok := Parse(ref.String()); !ok || again != ref {
			t.Fatalf("%q relu en %+v, %v", ref.String(), again, ok)
		}
	})
}
