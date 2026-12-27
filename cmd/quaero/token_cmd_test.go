// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"strings"
	"testing"
)

func TestReadToken(t *testing.T) {
	for in, want := range map[string]string{
		"ghp_a\n":              "ghp_a",
		"\ufeffghp_a\r\nautre": "ghp_a",
		"  ghp_a  ":            "ghp_a",
	} {
		if got, err := readToken(strings.NewReader(in)); err != nil || got != want {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "\n", "  \r\n"} {
		if _, err := readToken(strings.NewReader(in)); err == nil {
			t.Errorf("%q accepte", in)
		}
	}
}

// Quel que soit l'echec du clone, le jeton n'apparait pas dans le message, ni
// tel quel ni code.
func TestJetonAbsentDesErreursDeClone(t *testing.T) {
	const token = "ghp_TresSecret"
	leak := " " + token + " " + basicAuth(token)
	for _, out := range []string{
		"fatal: Could not resolve host: github.com",
		"fatal: could not read Username for 'https://github.com'",
		"fatal: Authentication failed for",
		"fatal: The requested URL returned error: 403",
		"fatal: repository not found",
		"fatal: early EOF",
		"error: autre chose",
	} {
		for _, withToken := range []bool{true, false} {
			msg := cloneError(ref, redact(out+leak, token), nil, withToken).Error()
			if strings.Contains(msg, token) || strings.Contains(msg, basicAuth(token)) {
				t.Errorf("jeton dans l'erreur: %s", msg)
			}
		}
	}
	if got := redact("rien", ""); got != "rien" {
		t.Errorf("texte change sans jeton: %q", got)
	}
}
