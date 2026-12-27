// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package vault

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	advapi32   = syscall.NewLazyDLL("advapi32.dll")
	credRead   = advapi32.NewProc("CredReadW")
	credWrite  = advapi32.NewProc("CredWriteW")
	credDelete = advapi32.NewProc("CredDeleteW")
	credFree   = advapi32.NewProc("CredFree")
)

const (
	credGeneric = 1
	// credLocalMachine garde l'identifiant sur cette machine, pour cet
	// utilisateur: il ne suit pas un profil itinerant.
	credLocalMachine = 2
	// credMaxBlob est la taille maximale d'un identifiant generique.
	credMaxBlob = 5 * 512

	errorNotFound = syscall.Errno(1168)
)

// credential est la structure CREDENTIALW de wincred.h.
type credential struct {
	flags          uint32
	kind           uint32
	targetName     *uint16
	comment        *uint16
	lastWritten    syscall.Filetime
	blobSize       uint32
	blob           *byte
	persist        uint32
	attributeCount uint32
	attributes     uintptr
	targetAlias    *uint16
	userName       *uint16
}

type windowsVault struct{ target, user *uint16 }

func open(service, account string) (Vault, error) {
	for _, p := range []*syscall.LazyProc{credRead, credWrite, credDelete, credFree} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}
	target, err := syscall.UTF16PtrFromString(service + ":" + account)
	if err != nil {
		return nil, err
	}
	user, err := syscall.UTF16PtrFromString(account)
	if err != nil {
		return nil, err
	}
	return windowsVault{target, user}, nil
}

func (windowsVault) Name() string { return "le Gestionnaire d'identifiants de Windows" }

// Les appels ci-dessous passent des pointeurs a l'API de Windows: c'est la
// seule facon de l'atteindre sans bibliotheque. Chaque pointeur vise une valeur
// de Go vivante pendant l'appel, ou une zone rendue par Windows, copiee puis
// liberee.

func (v windowsVault) Get() (string, error) {
	var c *credential
	// #nosec G103 -- justification ci-dessus
	ok, _, err := credRead.Call(uintptr(unsafe.Pointer(v.target)), credGeneric, 0, uintptr(unsafe.Pointer(&c)))
	runtime.KeepAlive(v)
	if ok == 0 {
		if errors.Is(err, errorNotFound) {
			return "", ErrAbsent
		}
		return "", fmt.Errorf("lecture du Gestionnaire d'identifiants: %w", err)
	}
	// #nosec G103 -- justification ci-dessus
	defer func() { _, _, _ = credFree.Call(uintptr(unsafe.Pointer(c))) }()
	if c.blob == nil || c.blobSize == 0 || c.blobSize > credMaxBlob {
		return "", ErrAbsent
	}
	// #nosec G103 -- justification ci-dessus
	return string(unsafe.Slice(c.blob, c.blobSize)), nil
}

func (v windowsVault) Set(secret string) error {
	if len(secret) == 0 || len(secret) > credMaxBlob {
		return errors.New("secret vide ou trop long")
	}
	blob := []byte(secret)
	c := credential{
		kind: credGeneric, targetName: v.target, userName: v.user, persist: credLocalMachine,
		// #nosec G115 -- longueur bornee par credMaxBlob
		blobSize: uint32(len(blob)), blob: &blob[0],
	}
	// #nosec G103 -- justification ci-dessus
	ok, _, err := credWrite.Call(uintptr(unsafe.Pointer(&c)), 0)
	runtime.KeepAlive(blob)
	if ok == 0 {
		return fmt.Errorf("ecriture dans le Gestionnaire d'identifiants: %w", err)
	}
	return nil
}

func (v windowsVault) Delete() error {
	// #nosec G103 -- justification ci-dessus
	ok, _, err := credDelete.Call(uintptr(unsafe.Pointer(v.target)), credGeneric, 0)
	runtime.KeepAlive(v)
	if ok == 0 && !errors.Is(err, errorNotFound) {
		return fmt.Errorf("effacement dans le Gestionnaire d'identifiants: %w", err)
	}
	return nil
}
