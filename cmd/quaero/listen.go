// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"syscall"

	"github.com/terrypsv/Quaero/internal/webui"
)

// defaultAddr est l'adresse d'ecoute sans -addr.
const defaultAddr = "127.0.0.1:7777"

// sparePorts sont essayes, dans l'ordre, quand le systeme reserve le port par
// defaut. Hyper-V et le NAT de Windows mettent de cote des plages entieres,
// tirees au sort au demarrage. Les memes ports a chaque fois gardent la meme
// adresse, donc les reglages que le navigateur y associe. Zero laisse le systeme
// choisir.
var sparePorts = []int{17777, 27777, 37777, 0}

// Codes de Windows pour une ecoute refusee. Ceux des autres systemes ont un nom
// dans syscall.
const (
	winAccessDenied = syscall.Errno(10013)
	winAddrInUse    = syscall.Errno(10048)
	winNoAddress    = syscall.Errno(10049)
	winNoFamily     = syscall.Errno(10047)
)

func isErrno(err error, codes ...syscall.Errno) bool {
	var e syscall.Errno
	if !errors.As(err, &e) {
		return false
	}
	for _, c := range codes {
		if e == c {
			return true
		}
	}
	return false
}

// portReserved dit que le systeme refuse ce port sans que personne n'y ecoute
// forcement. Ailleurs que sous Windows, ce refus ne concerne que les ports sous
// 1024 et demande une decision de l'utilisateur.
func portReserved(err error) bool {
	return runtime.GOOS == "windows" && isErrno(err, winAccessDenied)
}

func portInUse(err error) bool { return isErrno(err, syscall.EADDRINUSE, winAddrInUse) }

// listening est une ecoute ouverte.
type listening struct {
	listeners []net.Listener
	// addr est l'adresse reellement ecoutee.
	addr string
	// shown est l'adresse a ouvrir: quaero.localhost, ou l'adresse IP quand ce
	// nom pourrait mener a un autre programme.
	shown string
	// moved dit que le port par defaut etait reserve.
	moved bool
}

// listenFunc est net.Listen, remplace dans les tests.
type listenFunc func(network, addr string) (net.Listener, error)

// openListening ouvre l'ecoute sur addr. explicit dit que l'utilisateur a choisi
// l'adresse: elle n'est alors jamais remplacee par une autre.
func openListening(listen listenFunc, addr string, explicit bool) (listening, error) {
	main, err := listen("tcp", addr)
	moved := false
	if err != nil && !explicit && portReserved(err) {
		host, _, serr := net.SplitHostPort(addr)
		if serr != nil {
			return listening{}, serr
		}
		for _, p := range sparePorts {
			if l, e := listen("tcp", net.JoinHostPort(host, strconv.Itoa(p))); e == nil {
				main, err, moved = l, nil, true
				break
			}
		}
	}
	if err != nil {
		return listening{}, err
	}
	out := listening{listeners: []net.Listener{main}, addr: addr, shown: addr, moved: moved}
	// L'adresse reelle, aussi quand -addr laisse le systeme choisir le port: le
	// controle de l'hote compare le port.
	if _, port, serr := net.SplitHostPort(addr); moved || (serr == nil && port == "0") {
		out.addr = main.Addr().String()
		out.shown = out.addr
	}

	// Le navigateur essaie quaero.localhost en IPv6 d'abord. Si un autre
	// programme y tenait ce port, il recevrait le lien d'ouverture et son jeton:
	// Quaero occupe donc les deux adresses, ou se passe du nom.
	host, _, err := net.SplitHostPort(out.addr)
	if err != nil || host != "127.0.0.1" {
		return out, nil
	}
	_, port, err := net.SplitHostPort(main.Addr().String())
	if err != nil {
		return out, nil
	}
	six, err := listen("tcp6", net.JoinHostPort("::1", port))
	switch {
	case err == nil:
		out.listeners = append(out.listeners, six)
	case isErrno(err, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, winNoAddress, winNoFamily):
		// Sans IPv6 sur la machine, personne ne peut ecouter la.
	default:
		return out, nil
	}
	out.shown = net.JoinHostPort(webui.LocalName, port)
	return out, nil
}

// listenError dit pourquoi l'ecoute a echoue et quoi faire. Un port reserve par
// le systeme n'est pas un Quaero deja lance.
func listenError(addr string, err error) string {
	switch {
	case portInUse(err):
		return fmt.Sprintf("ecoute sur %s impossible, un programme utilise deja ce port. Quaero tourne peut-etre deja: ouvrir %s dans le navigateur, ou choisir un autre port avec -addr", addr, webui.URL(addr))
	case portReserved(err):
		return fmt.Sprintf("ecoute sur %s impossible, Windows reserve ce port (souvent Hyper-V). Choisir un autre port avec -addr, ou voir les plages reservees: netsh interface ipv4 show excludedportrange protocol=tcp", addr)
	}
	return fmt.Sprintf("ecoute sur %s impossible: %v. Choisir une autre adresse avec -addr", addr, err)
}
