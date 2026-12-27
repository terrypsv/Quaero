// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/terrypsv/Quaero/internal/vault"
)

// Le jeton vit dans le coffre du systeme. Le fichier de configuration n'est
// plus que le repli d'une machine sans coffre, et l'ancien emplacement, vide
// des que le jeton a pu etre deplace.
const (
	configDir  = ".quaero"
	configFile = "config.json"
)

type storedConfig struct {
	Token string `json:"token"`
}

// openVault ouvre l'emplacement du jeton. Une variable pour que les tests ne
// touchent jamais le coffre de l'utilisateur.
var openVault = func() (vault.Vault, error) { return vault.Open("quaero", "github") }

// ConfigPath returns where the token is kept when the system has no vault.
func ConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("repertoire personnel introuvable: %w", err)
	}
	return filepath.Join(home, configDir, configFile), nil
}

// Saved dit ou un jeton a ete range.
type Saved struct {
	// Where nomme le coffre, ou le chemin du fichier.
	Where string
	// Plain est la raison pour laquelle le jeton est en clair dans un fichier.
	// Nil quand il est dans le coffre.
	Plain error
}

// SaveToken range le jeton dans le coffre du systeme, ou a defaut dans le
// fichier de configuration, lisible par son proprietaire seul.
func SaveToken(token string) (Saved, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Saved{}, errors.New("jeton vide")
	}
	if !vault.Valid(token) {
		return Saved{}, errors.New("ce n'est pas un jeton GitHub: caracteres inattendus")
	}
	path, err := ConfigPath()
	if err != nil {
		return Saved{}, err
	}

	v, reason := openVault()
	if reason == nil {
		if reason = vault.Store(v, token); reason == nil {
			// L'ancien fichier passerait devant le coffre a la lecture.
			if err := removeConfig(path); err != nil {
				return Saved{}, fmt.Errorf("jeton range dans %s, mais l'ancien reste en clair dans %s: %w", v.Name(), path, err)
			}
			return Saved{Where: v.Name()}, nil
		}
	}
	if err := writeConfig(path, token); err != nil {
		return Saved{}, err
	}
	return Saved{Where: path, Plain: reason}, nil
}

// writeConfig ecrit le fichier d'un seul geste, en 0600 des sa creation.
//
// A credential written world-readable is a credential shared with every
// process on the machine. On Unix the mode is enforced; on Windows the file
// inherits the profile directory's protection, which is user-scoped by
// default, and the difference is stated rather than glossed over.
func writeConfig(path, token string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creation du repertoire de configuration: %w", err)
	}
	payload, err := json.MarshalIndent(storedConfig{Token: token}, "", "  ")
	if err != nil {
		return err
	}
	// CreateTemp cree en 0600: le jeton n'est jamais lisible par un autre
	// compte, meme si l'ancien fichier l'etait.
	tmp, err := os.CreateTemp(dir, configFile+".*")
	if err != nil {
		return fmt.Errorf("ecriture de la configuration: %w", err)
	}
	_, werr := tmp.Write(append(payload, '\n'))
	if err := errors.Join(werr, tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("ecriture de la configuration: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("ecriture de la configuration: %w", err)
	}
	return nil
}

// readConfig lit le jeton du fichier. Un fichier absent n'est pas une erreur,
// un fichier illisible en est une: l'ignorer ferait chercher en anonyme sans
// que personne comprenne pourquoi.
func readConfig(path string) (string, error) {
	// #nosec G304 -- chemin fixe du fichier de configuration (ConfigPath), sous le
	// dossier utilisateur, jamais issu d'une entree externe.
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var cfg storedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		// Le detail de l'erreur citerait un morceau du fichier, donc peut-etre
		// du jeton.
		return "", errors.New("le contenu n'est pas du JSON valide")
	}
	return strings.TrimSpace(cfg.Token), nil
}

func removeConfig(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Credential est le jeton trouve, et ce qu'il faut en dire a l'utilisateur.
type Credential struct {
	Token string
	// Source dit ou il a ete lu: une variable, le coffre ou le fichier.
	Source string
	// Notices sont les phrases a afficher: jeton deplace, fichier illisible,
	// coffre muet. Aucune ne cite le jeton.
	Notices []string
}

// loadStored rend le jeton enregistre. Un jeton encore dans le fichier est
// deplace dans le coffre, et le fichier efface seulement quand le coffre l'a
// rendu a la relecture.
func loadStored() Credential {
	var c Credential
	path, err := ConfigPath()
	if err != nil {
		return c
	}
	token, err := readConfig(path)
	if err != nil {
		c.Notices = append(c.Notices, fmt.Sprintf("jeton enregistre illisible dans %s (%v). Le remplacer avec quaero -save-token -, ou l'effacer avec quaero -forget-token", path, err))
	}
	v, verr := openVault()
	if token != "" {
		c.Token, c.Source = token, SourceFile
		if verr != nil {
			// Machine sans coffre: le repli a ete annonce a l'enregistrement.
			return c
		}
		if err := vault.Store(v, token); err != nil {
			c.Notices = append(c.Notices, fmt.Sprintf("jeton laisse en clair dans %s, %s ne l'a pas pris (%v)", path, v.Name(), err))
			return c
		}
		c.Source = SourceVault
		if err := removeConfig(path); err != nil {
			c.Notices = append(c.Notices, fmt.Sprintf("jeton copie dans %s, mais l'ancien fichier en clair n'a pas pu etre efface: %s (%v)", v.Name(), path, err))
			return c
		}
		c.Notices = append(c.Notices, fmt.Sprintf("jeton deplace de %s vers %s, le fichier en clair est efface", path, v.Name()))
		return c
	}
	if verr != nil {
		return c
	}
	switch token, err := v.Get(); {
	case err == nil:
		c.Token, c.Source = strings.TrimSpace(token), SourceVault
	case !errors.Is(err, vault.ErrAbsent):
		c.Notices = append(c.Notices, fmt.Sprintf("%s ne repond pas, recherche sans jeton (%v)", v.Name(), err))
	}
	return c
}

// ForgetToken oublie le jeton partout ou Quaero a pu le ranger.
func ForgetToken() error {
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	err = removeConfig(path)
	if v, verr := openVault(); verr == nil {
		err = errors.Join(err, v.Delete())
	}
	return err
}

// chmodded est vrai la ou les droits POSIX protegent le fichier de repli.
const chmodded = runtime.GOOS != "windows"

// PlainWarning dit ce que vaut un jeton range en clair, et pourquoi il l'est.
func (s Saved) PlainWarning() string {
	if s.Plain == nil {
		return ""
	}
	who := "lisible par ton compte seul"
	if !chmodded {
		who = "protege par les droits de ton profil"
	}
	return fmt.Sprintf("pas de coffre utilisable (%v): le jeton est en clair dans ce fichier, %s", s.Plain, who)
}
