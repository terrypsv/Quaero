// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package vault range un secret dans le coffre du systeme: le Gestionnaire
// d'identifiants de Windows, le Trousseau de macOS, le Secret Service ailleurs.
//
// Un coffre chiffre le secret avec la session de l'utilisateur. Il ne sort donc
// ni avec une sauvegarde, ni avec un dossier synchronise, ni avec un disque
// copie. Il ne protege pas d'un programme malveillant deja lance par ce meme
// utilisateur: celui-la peut demander le secret comme Quaero le fait.
//
// Aucune bibliotheque n'est utilisee. Le secret ne passe jamais par une ligne
// de commande, que les autres processus peuvent lire.
package vault

import (
	"errors"
	"fmt"
	"regexp"
)

// ErrAbsent dit que le coffre repond et qu'il ne contient pas le secret.
var ErrAbsent = errors.New("aucun secret range")

// Vault est un emplacement du coffre, pour un seul secret.
type Vault interface {
	// Name nomme le coffre dans une phrase: « le Trousseau de macOS ».
	Name() string
	// Get rend le secret, ou ErrAbsent.
	Get() (string, error)
	Set(secret string) error
	// Delete oublie le secret. En oublier un absent n'est pas une erreur.
	Delete() error
}

// secretRe limite un secret aux caracteres d'un jeton. Il traverse
// l'interpreteur de l'outil de macOS: rien ne doit pouvoir y ouvrir une autre
// commande.
var secretRe = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

// maxSecret borne la longueur d'un secret, loin au-dessus d'un jeton GitHub.
const maxSecret = 1024

// Valid dit si un secret peut etre range.
func Valid(secret string) bool {
	return len(secret) <= maxSecret && secretRe.MatchString(secret)
}

var nameRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// Open rend l'emplacement account du service dans le coffre du systeme. Il
// echoue quand le systeme n'en a pas d'utilisable.
func Open(service, account string) (Vault, error) {
	if !nameRe.MatchString(service) || !nameRe.MatchString(account) {
		return nil, fmt.Errorf("emplacement de coffre invalide: %q, %q", service, account)
	}
	return open(service, account)
}

// Store range le secret puis le relit: un outil qui rend la main sans erreur
// n'a pas toujours ecrit.
func Store(v Vault, secret string) error {
	if !Valid(secret) {
		return errors.New("caracteres inattendus dans le secret")
	}
	if err := v.Set(secret); err != nil {
		return err
	}
	got, err := v.Get()
	if err != nil {
		return fmt.Errorf("relecture: %w", err)
	}
	if got != secret {
		return errors.New("le coffre ne rend pas ce qui y a ete range")
	}
	return nil
}
