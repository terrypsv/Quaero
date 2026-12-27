// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package github

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Un jeton sans aucune permission suffit pour chercher, et un jeton a grain fin
// en lecture du contenu suffit pour lire un depot prive. Un jeton classique
// portant repo ou workflow peut ecrire partout: s'il fuit, tout le compte suit.

// CheckToken demande a GitHub ce que vaut le jeton, sans depenser de quota. Il
// rend les portees d'un jeton classique. Un jeton a grain fin n'en annonce
// aucune: GitHub ne dit pas ce qu'il permet.
func (c *Client) CheckToken(ctx context.Context) ([]string, error) {
	req, err := c.newRequest(ctx, c.BaseURL+"/rate_limit")
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("appel GitHub: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, ErrTokenRefused
	default:
		return nil, fmt.Errorf("GitHub a repondu %d", resp.StatusCode)
	}
	var scopes []string
	for _, s := range strings.Split(resp.Header.Get("X-OAuth-Scopes"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			scopes = append(scopes, s)
		}
	}
	return scopes, nil
}

// ErrTokenRefused dit que GitHub ne connait pas ce jeton.
var ErrTokenRefused = fmt.Errorf("GitHub refuse ce jeton, mal recopie, expire ou revoque")

// ScopeWarning previent quand un jeton permet plus que ce dont Quaero se sert.
// Il rend "" quand il n'y a rien a dire.
func ScopeWarning(scopes []string) string {
	if len(scopes) == 0 {
		return ""
	}
	return fmt.Sprintf("ce jeton permet plus que necessaire (%s). Pour chercher, un jeton sans permission suffit. Pour un depot prive, un jeton a grain fin en lecture du contenu suffit", strings.Join(scopes, ", "))
}
