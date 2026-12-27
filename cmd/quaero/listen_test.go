// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"errors"
	"net"
	"net/http"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/terrypsv/Quaero/internal/webui"
)

// fakeListener n'ouvre rien: il porte seulement son adresse.
type fakeListener struct {
	net.Listener
	addr string
}

type fakeAddr string

func (fakeAddr) Network() string      { return "tcp" }
func (a fakeAddr) String() string     { return string(a) }
func (l fakeListener) Addr() net.Addr { return fakeAddr(l.addr) }

// system simule un systeme qui refuse certaines adresses.
func system(refused map[string]error) (listenFunc, *[]string) {
	var tried []string
	return func(_, addr string) (net.Listener, error) {
		tried = append(tried, addr)
		if err := refused[addr]; err != nil {
			return nil, &net.OpError{Op: "listen", Err: err}
		}
		if h, p, _ := net.SplitHostPort(addr); p == "0" {
			addr = net.JoinHostPort(h, "54321")
		}
		return fakeListener{addr: addr}, nil
	}, &tried
}

func TestEcouteOrdinaire(t *testing.T) {
	listen, tried := system(nil)
	got, err := openListening(listen, defaultAddr, false)
	if err != nil || got.moved || got.addr != defaultAddr || got.shown != "quaero.localhost:7777" || len(got.listeners) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	// Les deux adresses de la boucle locale sont tenues.
	if strings.Join(*tried, " ") != "127.0.0.1:7777 [::1]:7777" {
		t.Errorf("essais = %v", *tried)
	}
}

// Un autre programme tient ::1: le nom y menerait, avec le jeton. Quaero s'en
// tient a l'adresse IP. Une erreur inconnue ferme aussi cette voie.
func TestNomEvitePourUnAutreProgramme(t *testing.T) {
	for _, code := range []error{syscall.EADDRINUSE, winAddrInUse, errors.New("inconnue")} {
		listen, _ := system(map[string]error{"[::1]:7777": code})
		got, err := openListening(listen, defaultAddr, false)
		if err != nil || got.shown != defaultAddr || len(got.listeners) != 1 {
			t.Errorf("%v: %+v %v", code, got, err)
		}
	}
	// Sans IPv6 du tout, le nom ne peut mener qu'a Quaero.
	listen, _ := system(map[string]error{"[::1]:7777": syscall.EADDRNOTAVAIL})
	if got, err := openListening(listen, defaultAddr, false); err != nil || got.shown != "quaero.localhost:7777" {
		t.Errorf("sans IPv6: %+v %v", got, err)
	}
}

func TestPortReserveParWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("la reserve de ports est propre a Windows")
	}
	refused := map[string]error{defaultAddr: winAccessDenied, "127.0.0.1:17777": winAccessDenied}
	listen, _ := system(refused)
	got, err := openListening(listen, defaultAddr, false)
	if err != nil || !got.moved || got.addr != "127.0.0.1:27777" || got.shown != "quaero.localhost:27777" {
		t.Errorf("repli: %+v %v", got, err)
	}
	// Toute la liste reservee: le systeme choisit.
	for _, p := range []string{"27777", "37777"} {
		refused["127.0.0.1:"+p] = winAccessDenied
	}
	if got, err := openListening(listen, defaultAddr, false); err != nil || got.addr != "127.0.0.1:54321" {
		t.Errorf("port du systeme: %+v %v", got, err)
	}
	// Une adresse choisie par l'utilisateur n'est jamais remplacee, et le
	// message ne parle pas d'un Quaero deja lance.
	_, err = openListening(listen, defaultAddr, true)
	if err == nil {
		t.Fatal("adresse explicite remplacee")
	}
	if msg := listenError(defaultAddr, err); !strings.Contains(msg, "Windows reserve ce port") || strings.Contains(msg, "deja") {
		t.Errorf("message = %s", msg)
	}
}

// Un port occupe n'est pas remplace en silence: c'est souvent un autre Quaero.
func TestPortOccupe(t *testing.T) {
	listen, tried := system(map[string]error{defaultAddr: syscall.EADDRINUSE})
	_, err := openListening(listen, defaultAddr, false)
	if err == nil || len(*tried) != 1 || !strings.Contains(listenError(defaultAddr, err), "Quaero tourne peut-etre deja") {
		t.Errorf("essais %v, erreur %v", *tried, err)
	}
}

func TestEcouteAilleursQueSurLaBoucle(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:7777", "[::1]:7777", "192.168.1.5:7777"} {
		listen, tried := system(nil)
		got, err := openListening(listen, addr, true)
		if err != nil || got.shown != addr || len(*tried) != 1 {
			t.Errorf("%s: %+v %v", addr, got, err)
		}
	}
}

// Avec le vrai systeme: les deux adresses repondent, au meme port, sous le nom
// comme sous l'adresse IP.
func TestEcouteReelle(t *testing.T) {
	got, err := openListening(net.Listen, "127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	const token = "jeton-de-test"
	srv := &http.Server{Handler: (&webui.Server{Version: "test", Addr: got.addr, Token: token}).Handler()}
	defer srv.Close()
	for _, l := range got.listeners {
		go func() { _ = srv.Serve(l) }()
	}
	_, port, _ := net.SplitHostPort(got.addr)
	if port == "0" {
		t.Fatal("port reel inconnu")
	}
	for _, l := range got.listeners {
		for host, want := range map[string]int{
			webui.LocalName + ":" + port: http.StatusOK, "127.0.0.1:" + port: http.StatusOK,
			"evil.localhost:" + port: http.StatusForbidden, webui.LocalName + ":1": http.StatusForbidden,
		} {
			req, _ := http.NewRequest(http.MethodGet, "http://"+l.Addr().String()+"/api/version", nil)
			req.Host = host
			req.Header.Set("X-Quaero-Session", token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s par %s: %d, attendu %d", host, l.Addr(), resp.StatusCode, want)
			}
		}
	}
}
