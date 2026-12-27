// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows && !darwin

package vault

import (
	"errors"
	"fmt"
	"os/exec"
)

// secretService parle au coffre du bureau (GNOME Keyring, KWallet) par
// secret-tool, l'outil de libsecret.
type secretService struct{ bin, service, account string }

func open(service, account string) (Vault, error) {
	bin, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, errors.New("secret-tool introuvable, a installer avec le paquet libsecret-tools (Debian, Ubuntu, Kali) ou libsecret (Fedora, Arch)")
	}
	return secretService{bin, service, account}, nil
}

func (secretService) Name() string { return "le coffre du bureau (Secret Service)" }

func (s secretService) Get() (string, error) {
	out, code, err := runVaultTool("", s.bin, "lookup", "service", s.service, "account", s.account)
	switch {
	case err == nil && out != "":
		return out, nil
	// secret-tool sort en 1 sans un mot quand rien n'est range, et en 1 avec un
	// message quand le coffre ne repond pas.
	case err == nil, code == 1 && err.Error() == "code 1 ()":
		return "", ErrAbsent
	}
	return "", fmt.Errorf("lecture du coffre: %w", err)
}

func (s secretService) Set(secret string) error {
	_, _, err := runVaultTool(secret, s.bin, "store", "--label=Quaero", "service", s.service, "account", s.account)
	if err != nil {
		return fmt.Errorf("ecriture dans le coffre: %w", err)
	}
	return nil
}

func (s secretService) Delete() error {
	_, code, err := runVaultTool("", s.bin, "clear", "service", s.service, "account", s.account)
	if err != nil && (code != 1 || err.Error() != "code 1 ()") {
		return fmt.Errorf("effacement dans le coffre: %w", err)
	}
	return nil
}
