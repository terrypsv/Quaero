// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import "testing"

func TestVersionLine(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	for in, want := range map[string]string{
		"v0.5.0": "Quaero 0.5.0 par Terry PASSAVE",
		"dev":    "Quaero dev par Terry PASSAVE",
	} {
		version = in
		if got := versionLine(); got != want {
			t.Errorf("%q = %q, attendu %q", in, got, want)
		}
	}
	if builtVersion() == "" {
		t.Error("version vide")
	}
}
