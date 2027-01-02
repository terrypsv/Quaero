// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build navigateur

package webui

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Quaero/internal/proctree"
)

// Ce fichier pilote Chrome par son protocole de debogage, avec la seule
// bibliotheque standard: Quaero n'a aucune dependance, ses essais non plus. Le
// navigateur tourne sans fenetre, dans un profil jetable.

// chromePath rend le navigateur a piloter: celui de QUAERO_CHROME, sinon le
// premier trouve.
func chromePath() string {
	if p := os.Getenv("QUAERO_CHROME"); p != "" {
		return p
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	for _, p := range []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// startChrome lance le navigateur et rend l'adresse de son port de debogage.
func startChrome(t *testing.T) string {
	t.Helper()
	bin := chromePath()
	if bin == "" {
		t.Fatal("aucun navigateur Chrome, Chromium ou Edge: en installer un, ou le designer par QUAERO_CHROME")
	}
	// Pas t.TempDir: Chrome ecrit encore un instant apres son arret, et un
	// profil jetable mal efface ne doit pas faire echouer l'essai.
	profile, err := os.MkdirTemp("", "quaero-navigateur-")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "--headless=new", "--remote-debugging-port=0",
		"--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-extensions", "--disable-sync",
		"--window-size=1200,900", "about:blank")
	proctree.Prepare(cmd)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		for range 20 {
			if os.RemoveAll(profile) == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Logf("profil jetable reste en place: %s", profile)
	})
	for range 300 {
		data, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if port, _, ok := strings.Cut(string(data), "\n"); err == nil && ok {
			return "127.0.0.1:" + strings.TrimSpace(port)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("le navigateur n'a pas ouvert son port en 30 s")
	return ""
}

// tab est un onglet pilote. Un seul essai s'en sert a la fois.
type tab struct {
	t    *testing.T
	conn io.ReadWriteCloser
	in   *bufio.Reader
	id   int
	// faults garde ce que la page n'aurait pas du faire: une exception, un
	// script ou un style refuse par la politique de contenu.
	faults []string
}

func openTab(t *testing.T, debug string) *tab {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, "http://"+debug+"/json/new?about:blank", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var target struct {
		URL string `json:"webSocketDebuggerUrl"`
	}
	err = json.NewDecoder(resp.Body).Decode(&target)
	_ = resp.Body.Close()
	if err != nil || target.URL == "" {
		t.Fatalf("onglet refuse: %v", err)
	}
	req, err = http.NewRequest(http.MethodGet, "http"+strings.TrimPrefix(target.URL, "ws"), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "UXVhZXJvLWVzc2FpLTAwMQ==")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		t.Fatalf("pilotage refuse: %s", resp.Status)
	}
	b := &tab{t: t, conn: conn, in: bufio.NewReader(conn)}
	t.Cleanup(func() { _ = conn.Close() })
	for _, domain := range []string{"Page", "Runtime", "Log", "DOM"} {
		b.call(domain+".enable", nil)
	}
	return b
}

// send ecrit un message dans une trame de texte. Le masque, exige d'un client,
// peut etre nul: il ne protege que des relais, absents ici.
func (b *tab) send(method string, params any) int {
	b.t.Helper()
	b.id++
	if params == nil {
		params = struct{}{}
	}
	msg, err := json.Marshal(map[string]any{"id": b.id, "method": method, "params": params})
	if err != nil {
		b.t.Fatal(err)
	}
	head := []byte{0x81}
	switch n := len(msg); {
	case n < 126:
		head = append(head, 0x80|byte(n))
	case n < 1<<16:
		head = binary.BigEndian.AppendUint16(append(head, 0x80|126), uint16(n))
	default:
		head = binary.BigEndian.AppendUint64(append(head, 0x80|127), uint64(n))
	}
	head = append(head, 0, 0, 0, 0)
	if _, err := b.conn.Write(append(head, msg...)); err != nil {
		b.t.Fatal(err)
	}
	return b.id
}

// receive lit un message, en une ou plusieurs trames.
func (b *tab) receive() ([]byte, error) {
	var msg []byte
	for {
		var head [2]byte
		if _, err := io.ReadFull(b.in, head[:]); err != nil {
			return nil, err
		}
		size := uint64(head[1] & 0x7f)
		if size >= 126 {
			ext := make([]byte, 2)
			if size == 127 {
				ext = make([]byte, 8)
			}
			if _, err := io.ReadFull(b.in, ext); err != nil {
				return nil, err
			}
			size = 0
			for _, c := range ext {
				size = size<<8 | uint64(c)
			}
		}
		if size > 64<<20 {
			return nil, errors.New("message demesure")
		}
		part := make([]byte, size)
		if _, err := io.ReadFull(b.in, part); err != nil {
			return nil, err
		}
		switch head[0] & 0x0f {
		case 0, 1:
			msg = append(msg, part...)
			if head[0]&0x80 != 0 {
				return msg, nil
			}
		case 8:
			return nil, io.EOF
		}
	}
}

// call envoie une commande et attend sa reponse, en notant ce que la page fait
// pendant ce temps.
func (b *tab) call(method string, params any) json.RawMessage {
	b.t.Helper()
	watchdog := time.AfterFunc(30*time.Second, func() { _ = b.conn.Close() })
	defer watchdog.Stop()
	want := b.send(method, params)
	for {
		raw, err := b.receive()
		if err != nil {
			b.t.Fatalf("%s: navigateur muet: %v", method, err)
		}
		var msg struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
			Params json.RawMessage `json:"params"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.t.Fatal(err)
		}
		switch {
		case msg.ID == want && msg.Error != nil:
			b.t.Fatalf("%s: %s", method, msg.Error.Message)
		case msg.ID == want:
			return msg.Result
		case msg.Method == "Page.javascriptDialogOpening":
			// Une confirmation demandee par la page: oui.
			b.send("Page.handleJavaScriptDialog", map[string]any{"accept": true})
		case msg.Method == "Runtime.exceptionThrown":
			b.faults = append(b.faults, "exception: "+string(msg.Params))
		case msg.Method == "Log.entryAdded":
			var e struct {
				Entry struct {
					Source, Level, Text string
				}
			}
			// Une requete qui echoue pendant un arret de Quaero est attendue.
			if json.Unmarshal(msg.Params, &e) == nil && e.Entry.Level == "error" && e.Entry.Source != "network" {
				b.faults = append(b.faults, e.Entry.Source+": "+e.Entry.Text)
			}
		}
	}
}

// eval rend la valeur de l'expression js dans la page.
func (b *tab) eval(js string) any {
	b.t.Helper()
	var out struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	raw := b.call("Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true, "awaitPromise": true})
	if err := json.Unmarshal(raw, &out); err != nil {
		b.t.Fatal(err)
	}
	if out.Exception != nil {
		b.t.Fatalf("%s: %s", js, out.Exception)
	}
	return out.Result.Value
}

// until attend que js soit vrai. what dit ce qui etait attendu.
func (b *tab) until(what, js string) {
	b.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if b.eval("!!("+js+")") == true {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.t.Fatalf("jamais vu: %s\npage:\n%s", what, b.eval("document.body.innerText"))
}

// sees attend un texte visible dans selector.
func (b *tab) sees(selector, text string) {
	b.t.Helper()
	b.until(fmt.Sprintf("%q dans %s", text, selector), fmt.Sprintf(
		`[...document.querySelectorAll(%s)].some(e => e.innerText.toLowerCase().includes(%s.toLowerCase()))`, js(selector), js(text)))
}

// click clique a la souris au milieu de l'element, comme le ferait une main: un
// element cache ou recouvert ne se clique pas.
func (b *tab) click(selector, text string) {
	b.t.Helper()
	find := fmt.Sprintf(`[...document.querySelectorAll(%s)].find(e => e.offsetParent && e.innerText.toLowerCase().includes(%s.toLowerCase()))`, js(selector), js(text))
	b.until(fmt.Sprintf("%s %q a cliquer", selector, text), find)
	at, ok := b.eval(`(() => {
		const e = ` + find + `;
		e.scrollIntoView({block: "center"});
		const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
		const top = document.elementFromPoint(x, y);
		return e.contains(top) || (top && top.contains(e)) ? [x, y] : null;
	})()`).([]any)
	if !ok {
		b.t.Fatalf("%s %q est recouvert par un autre element", selector, text)
	}
	for _, kind := range []string{"mousePressed", "mouseReleased"} {
		b.call("Input.dispatchMouseEvent", map[string]any{"type": kind, "x": at[0], "y": at[1], "button": "left", "clickCount": 1})
	}
}

// write vide le champ selector et y tape text.
func (b *tab) write(selector, text string) {
	b.t.Helper()
	b.eval(fmt.Sprintf(`(() => { const e = document.querySelector(%s); e.focus(); e.select(); })()`, js(selector)))
	b.call("Input.insertText", map[string]any{"text": text})
}

func (b *tab) enter() {
	b.t.Helper()
	for _, kind := range []string{"keyDown", "keyUp"} {
		b.call("Input.dispatchKeyEvent", map[string]any{"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "text": "\r"})
	}
}

// choose donne des fichiers au champ de fichier selector.
func (b *tab) choose(selector string, files ...string) {
	b.t.Helper()
	var doc struct {
		Root struct {
			NodeID int `json:"nodeId"`
		} `json:"root"`
	}
	var node struct {
		NodeID int `json:"nodeId"`
	}
	if err := json.Unmarshal(b.call("DOM.getDocument", nil), &doc); err != nil {
		b.t.Fatal(err)
	}
	if err := json.Unmarshal(b.call("DOM.querySelector", map[string]any{"nodeId": doc.Root.NodeID, "selector": selector}), &node); err != nil {
		b.t.Fatal(err)
	}
	b.call("DOM.setFileInputFiles", map[string]any{"nodeId": node.NodeID, "files": files})
}

// size donne a la page la taille d'un ecran.
func (b *tab) size(width, height int) {
	b.t.Helper()
	b.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false})
}

// clean verifie que la page n'a rien fait d'interdit depuis son ouverture.
func (b *tab) clean() {
	b.t.Helper()
	if b.eval("window.pris || 0") != float64(0) {
		b.t.Error("du code venu d'un depot s'est execute dans la page")
	}
	for _, f := range b.faults {
		b.t.Errorf("faute de la page: %s", f)
	}
}

// js ecrit s comme une chaine JavaScript.
func js(s string) string {
	out, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(out)
}

// slow allonge un delai la ou une machine d'integration est lente a demarrer un
// programme.
func slow(d time.Duration) time.Duration {
	if runtime.GOOS == "darwin" {
		return 2 * d
	}
	return d
}
