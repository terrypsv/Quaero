// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package vault

import (
	"fmt"
	"os"
	"strings"
)

// securityTool est l'outil d'Apple pour le Trousseau, par son chemin systeme et
// jamais cherche dans le PATH.
const securityTool = "/usr/bin/security"

// errItemNotFound est le code de sortie de security quand rien n'est range.
const errItemNotFound = 44

type keychain struct{ service, account string }

func open(service, account string) (Vault, error) {
	if _, err := os.Stat(securityTool); err != nil {
		return nil, err
	}
	// Sans trousseau par defaut, security ouvre une fenetre pour en proposer un
	// et attend: une session distante ou un compte de service resterait bloque.
	out, _, err := runVaultTool("", securityTool, "default-keychain")
	if err != nil {
		return nil, fmt.Errorf("aucun trousseau par defaut: %w", err)
	}
	path := strings.Trim(strings.TrimSpace(out), `"`)
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("trousseau par defaut introuvable: %w", err)
	}
	return keychain{service, account}, nil
}

func (keychain) Name() string { return "le Trousseau de macOS" }

func (k keychain) Get() (string, error) {
	out, code, err := runVaultTool("", securityTool, "find-generic-password", "-s", k.service, "-a", k.account, "-w")
	switch {
	case code == errItemNotFound:
		return "", ErrAbsent
	case err != nil:
		return "", fmt.Errorf("lecture du Trousseau: %w", err)
	}
	return strings.TrimRight(out, "\n"), nil
}

// Set passe par le mode interactif de security: la commande, secret compris, est
// lue sur l'entree standard. En argument, elle se lirait dans la liste des
// processus. Valid garantit que le secret ne contient ni espace ni guillemet.
func (k keychain) Set(secret string) error {
	if !Valid(secret) {
		return fmt.Errorf("caracteres inattendus dans le secret")
	}
	line := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n", k.service, k.account, secret)
	if _, _, err := runVaultTool(line, securityTool, "-i"); err != nil {
		return fmt.Errorf("ecriture dans le Trousseau: %w", err)
	}
	return nil
}

func (k keychain) Delete() error {
	_, code, err := runVaultTool("", securityTool, "delete-generic-password", "-s", k.service, "-a", k.account)
	if err != nil && code != errItemNotFound {
		return fmt.Errorf("effacement dans le Trousseau: %w", err)
	}
	return nil
}
