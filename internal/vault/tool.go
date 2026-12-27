// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/terrypsv/Quaero/internal/proctree"
)

// toolTimeout laisse le temps de deverrouiller le coffre dans la fenetre que le
// systeme ouvre, sans bloquer Quaero si personne ne repond.
const toolTimeout = 20 * time.Second

// runVaultTool lance l'outil de coffre du systeme et rend sa sortie et son code.
// Le secret, s'il y en a un, passe par l'entree standard. Il ne figure dans
// aucun message d'erreur.
func runVaultTool(stdin, bin string, args ...string) (stdout string, code int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	// #nosec G204 -- outil du systeme, arguments fixes ou verifies par Open.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, bin, args...)
	proctree.Prepare(cmd)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return "", -1, errors.New("le coffre n'a pas repondu a temps")
	}
	var exit *exec.ExitError
	switch {
	case runErr == nil:
		return out.String(), 0, nil
	case errors.As(runErr, &exit):
		msg := strings.TrimSpace(errOut.String())
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		return out.String(), exit.ExitCode(), fmt.Errorf("code %d (%s)", exit.ExitCode(), msg)
	}
	return "", -1, runErr
}
