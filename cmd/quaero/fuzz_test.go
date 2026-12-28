// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"strings"
	"testing"
	"unicode"
)

func FuzzPrintable(f *testing.F) {
	f.Add("a\x1b]52;c;eA==\x07b\u202e")
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range printable(s) {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				t.Fatalf("%q laisse passer %U", s, r)
			}
		}
	})
}

func FuzzRedact(f *testing.F) {
	f.Add("fatal: ghp_x refuse", "ghp_x")
	f.Fuzz(func(t *testing.T, out, token string) {
		if len(token) < 8 || strings.Contains("***", token) {
			return
		}
		if got := redact(out+token+basicAuth(token), token); strings.Contains(got, token) || strings.Contains(got, basicAuth(token)) {
			t.Fatalf("jeton encore la: %q", got)
		}
	})
}

func FuzzParseGitVersion(f *testing.F) {
	f.Add("git version 2.56.1.windows.1")
	f.Add("git version 99999999999999999999.1")
	f.Fuzz(func(t *testing.T, s string) {
		if v, ok := parseGitVersion(s); ok && (v[0] < 0 || v[1] < 0 || v[2] < 0) {
			t.Fatalf("%q = %v", s, v)
		}
	})
}
