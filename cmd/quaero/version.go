// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"runtime/debug"
	"strings"
)

// versionLine est la reponse de --version, la meme sur toute la suite: nom,
// version, auteur.
func versionLine() string {
	return "Quaero " + strings.TrimPrefix(version, "v") + " par Terry PASSAVE"
}

// builtVersion rend la version que Go inscrit dans un binaire compile sans
// -ldflags, tiree de git, ou "dev".
func builtVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
