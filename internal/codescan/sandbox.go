// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

package codescan

import "context"

// Analyser du code tiers n'est pas sans risque: govulncheck charge le graphe
// des paquets, ce qui compile le code source analyse. La compilation elle-meme
// n'execute rien, mais deux chemins detournes le peuvent, et un depot hostile
// peut les armer. Ce fichier les ferme pour un scan marque non fiable.
//
// Ce n'est pas une isolation complete. Le bac a sable d'execution (conteneur ou
// VM) reste a faire, et pour du code vraiment douteux il faut scanner dans une
// machine jetable. Ce durcissement retire les armes les plus simples, il ne
// remplace pas une cloison.

// hardenedEnv rend les variables d'environnement a imposer aux moteurs pour un
// depot non fiable. Elles s'ajoutent a l'environnement du processus, en der-
// niere position, donc elles gagnent.
func hardenedEnv() []string {
	return []string{
		// Un go.mod hostile peut demander une autre chaine d'outils Go, que
		// `go` telechargerait puis executerait. local l'en empeche: seule la
		// chaine deja installee tourne.
		"GOTOOLCHAIN=local",
		// cgo invoque le compilateur C sur du code C du depot. Coupe, aucun
		// compilateur C n'est lance sur la cible.
		"CGO_ENABLED=0",
		// Pas d'invite de mot de passe qui bloquerait un scan sans surveillance.
		"GIT_TERMINAL_PROMPT=0",
		// Tolere un go.sum incomplet plutot que d'echouer avant d'analyser. Les
		// modules manquants viennent du proxy officiel, verifies par la base de
		// sommes de controle: jamais d'un hote nomme par le go.mod du depot,
		// ni par git ou un autre gestionnaire de versions.
		"GOFLAGS=-mod=mod",
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"GOVCS=*:off",
		// Les reglages Go du poste ouvriraient des exceptions a ces regles.
		// Une variable vide ne suffit pas a effacer ceux de go env -w.
		"GOENV=off",
		"GOPRIVATE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOINSECURE=",
		// Ni identifiant ni jeton: aucun moteur n'en a besoin pour lire du code.
		"GOAUTH=off",
		"GITHUB_TOKEN=",
		"GH_TOKEN=",
		"SEMGREP_APP_TOKEN=",
	}
}

type envKey struct{}

type untrustedKey struct{}

// withUntrusted marque ctx: le depot analyse n'est pas de confiance, ses
// annotations d'exclusion (#nosec, nosemgrep) ne doivent rien cacher.
func withUntrusted(ctx context.Context) context.Context {
	return context.WithValue(ctx, untrustedKey{}, true)
}

func untrusted(ctx context.Context) bool {
	v, _ := ctx.Value(untrustedKey{}).(bool)
	return v
}

// withScanEnv attache a ctx les variables a imposer aux moteurs. runTool les
// lit et les applique au sous-processus.
func withScanEnv(ctx context.Context, env []string) context.Context {
	if len(env) == 0 {
		return ctx
	}
	return context.WithValue(ctx, envKey{}, env)
}

// withExtraEnv ajoute des variables a celles deja attachees a ctx, apres elles.
// govulncheck s'en sert pour viser un systeme (GOOS, GOARCH) sans perdre le
// durcissement d'un scan non fiable.
func withExtraEnv(ctx context.Context, env ...string) context.Context {
	base := scanEnv(ctx)
	all := make([]string, 0, len(base)+len(env))
	all = append(append(all, base...), env...)
	return withScanEnv(ctx, all)
}

// scanEnv rend les variables attachees a ctx, ou nil.
func scanEnv(ctx context.Context) []string {
	env, _ := ctx.Value(envKey{}).([]string)
	return env
}
