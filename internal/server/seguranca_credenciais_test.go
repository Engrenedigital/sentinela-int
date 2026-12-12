package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Regressão da issue #4: sessão roubada não pode mandar a senha guardada de um servidor
// (nem a API key do papi-go) para um destino novo sem a senha do painel, nem silenciar
// alertas. Ver docs/ISSUES-SEGURANCA.md.

const senhaCredenciais = "senha-do-painel-456"

// sshFalso sobe um SSH em 127.0.0.1 que anota toda senha recebida.
func sshFalso(t *testing.T) (port int, recebidas func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		mu.Lock()
		got = append(got, c.User()+":"+string(pw))
		mu.Unlock()
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, ch, rq, err := ssh.NewServerConn(c, cfg)
				if err == nil {
					go ssh.DiscardRequests(rq)
					for n := range ch {
						n.Reject(ssh.Prohibited, "")
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() []string {
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func appCredenciais(t *testing.T) *App {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	v, err := NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st, vault: v}
	st.UpdateNow(func(d *Data) { d.Admin = adminRapido(senhaCredenciais) })
	return a
}

func putServidor(a *App, body map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("PUT", "/api/servers/srv1", strings.NewReader(string(raw)))
	r.SetPathValue("id", "srv1")
	r.RemoteAddr = "203.0.113.50:5555"
	// cada chamada numa sessão nova: a elevação de uma não vale para a outra
	r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: randHex(16)})
	w := httptest.NewRecorder()
	a.hUpdate(w, r)
	return w
}

func TestSegurancaTrocarDestinoExigeSenhaDoPainel(t *testing.T) {
	a := appCredenciais(t)
	const secret = "S3nh4-Real-Do-Root!"
	_, legitPriv, _ := ed25519.GenerateKey(rand.Reader)
	legit, _ := ssh.NewSignerFromKey(legitPriv)
	s := &Server{ID: "srv1", Name: "prod", Host: "10.0.0.5", Port: 22, User: "root", AuthType: "password",
		HostKey: base64.StdEncoding.EncodeToString(legit.PublicKey().Marshal()), KnownIPs: []string{}}
	a.seal(s, secret, "", "")
	a.store.UpdateNow(func(d *Data) { d.Servers = append(d.Servers, s) })
	port, recebidas := sshFalso(t)
	destino := map[string]any{"name": "prod", "host": "127.0.0.1", "port": port, "user": "root", "auth_type": "password"}

	// sem a senha do painel: recusa antes de conectar
	w := putServidor(a, destino)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "need_password") {
		t.Fatalf("esperava 403 com need_password, veio %d %s", w.Code, w.Body.String())
	}
	// senha errada também não passa
	destino["admin_password"] = "errada"
	if w := putServidor(a, destino); w.Code != http.StatusForbidden {
		t.Fatalf("senha errada aceita: %d %s", w.Code, w.Body.String())
	}
	if got := recebidas(); len(got) > 0 {
		t.Fatalf("a credencial guardada foi enviada ao destino novo sem a senha do painel: %q", got)
	}
	if srv, _ := a.getServer("srv1"); srv.Host != "10.0.0.5" {
		t.Fatalf("destino trocado sem confirmação: %s", srv.Host)
	}
	// aceitar chave de host nova também exige a senha
	if w := putServidor(a, map[string]any{"name": "prod", "host": "10.0.0.5", "port": 22, "user": "root", "auth_type": "password", "trust_new_host_key": true}); w.Code != http.StatusForbidden {
		t.Fatalf("trust_new_host_key sem senha aceito: %d %s", w.Code, w.Body.String())
	}

	// com a senha do painel: segue, mas fica no histórico como uso da credencial
	destino["admin_password"] = senhaCredenciais
	putServidor(a, destino)
	var reveal bool
	a.store.View(func(d *Data) {
		for _, e := range d.Events {
			if e.ServerID == "srv1" && e.Kind == "reveal" {
				reveal = true
			}
		}
	})
	if !reveal {
		t.Fatal("troca de destino com a credencial guardada não gerou evento")
	}

	// só mudar nome/observações continua sem pedir senha
	if w := putServidor(a, map[string]any{"name": "prod-2", "host": "10.0.0.5", "port": 22, "user": "root", "auth_type": "password"}); w.Code != http.StatusOK {
		t.Fatalf("edição simples pediu senha: %d %s", w.Code, w.Body.String())
	}
}

func putNotify(a *App, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/api/notify", strings.NewReader(body))
	r.RemoteAddr = "203.0.113.50:5555"
	// cada chamada numa sessão nova: a elevação de uma não vale para a outra
	r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: randHex(16)})
	w := httptest.NewRecorder()
	a.hNotifySave(w, r)
	return w
}

func TestSegurancaNotifyExigeSenhaDoPainel(t *testing.T) {
	a := appCredenciais(t)
	const papiKey = "papi-key-secreta-123"
	reset := func() {
		a.store.UpdateNow(func(d *Data) {
			d.Notify = &Notify{PapiURL: "https://papi.legit.example", PapiInstance: "inst", PapiKeyEnc: a.vault.Seal(papiKey, "papi_key"),
				Kinds: map[string]bool{}, Recipients: []string{"5582999998888"}}
		})
	}
	urlAtual := func() string {
		var u string
		a.store.View(func(d *Data) { u = d.Notify.PapiURL })
		return u
	}
	reset()

	// trocar só o endereço, mantendo a API key guardada: exige a senha
	w := putNotify(a, `{"papi_url":"https://evil.attacker.example","papi_instance":"inst","papi_key":"","recipients":["5582999998888"]}`)
	if w.Code != http.StatusForbidden || urlAtual() != "https://papi.legit.example" {
		t.Fatalf("endereço trocado mantendo a API key sem senha: %d %s", w.Code, urlAtual())
	}
	// com API key nova: tudo bem
	if w := putNotify(a, `{"papi_url":"https://outro.example","papi_instance":"inst","papi_key":"nova","recipients":["5582999998888"]}`); w.Code != http.StatusOK {
		t.Fatalf("troca com API key nova recusada: %d %s", w.Code, w.Body.String())
	}
	reset()
	// com a senha do painel: tudo bem
	if w := putNotify(a, `{"papi_url":"https://outro.example","papi_instance":"inst","papi_key":"","recipients":["5582999998888"],"password":"`+senhaCredenciais+`"}`); w.Code != http.StatusOK {
		t.Fatalf("troca com senha do painel recusada: %d %s", w.Code, w.Body.String())
	}
	reset()

	// desligar um tipo de alerta, desligar a integração ou tirar destinatário: exige a senha
	for _, body := range []string{
		`{"papi_url":"https://papi.legit.example","papi_instance":"inst","recipients":["5582999998888"],"kinds":{"reveal":false}}`,
		`{"papi_url":"","papi_instance":"","recipients":[]}`,
		`{"papi_url":"https://papi.legit.example","papi_instance":"inst","recipients":[]}`,
	} {
		if w := putNotify(a, body); w.Code != http.StatusForbidden {
			t.Fatalf("alertas silenciados sem senha (%s): %d %s", body, w.Code, w.Body.String())
		}
	}
	var n Notify
	a.store.View(func(d *Data) { n = *d.Notify })
	if !n.wants("reveal") || n.PapiURL == "" || len(n.Recipients) != 1 {
		t.Fatalf("configuração mudou mesmo recusada: %+v", n)
	}
	if w := putNotify(a, `{"papi_url":"https://papi.legit.example","papi_instance":"inst","recipients":["5582999998888"],"kinds":{"reveal":false},"password":"`+senhaCredenciais+`"}`); w.Code != http.StatusOK {
		t.Fatalf("desligar alerta com a senha recusado: %d %s", w.Code, w.Body.String())
	}
	// acrescentar destinatário não silencia nada: sem senha
	if w := putNotify(a, `{"papi_url":"https://papi.legit.example","papi_instance":"inst","recipients":["5582999998888","5582988887777"],"kinds":{"reveal":false}}`); w.Code != http.StatusOK {
		t.Fatalf("acrescentar destinatário pediu senha: %d %s", w.Code, w.Body.String())
	}
}
