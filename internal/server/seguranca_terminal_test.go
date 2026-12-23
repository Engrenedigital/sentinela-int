package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSegurancaTerminalExigeSenha(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	abreModo := func(modo string) int {
		r := httptest.NewRequest("GET", "/ws/terminal?server=nao-existe&mode="+modo, nil)
		r.Header.Set("Origin", "http://"+r.Host)
		r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: sid})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	abre := func() int { return abreModo("shell") }
	// interativos e desconhecidos pedem a senha; os de leitura passam (404 = servidor inexistente)
	for _, m := range []string{"shell", "docker-exec", "kube-exec", "inventado", ""} {
		if c := abreModo(m); c != http.StatusForbidden {
			t.Fatalf("%q sem senha: %d", m, c)
		}
	}
	for _, m := range []string{"htop", "docker-stats", "docker-logs", "kube-logs"} {
		if c := abreModo(m); c != http.StatusNotFound {
			t.Fatalf("%q é só leitura e pediu senha: %d", m, c)
		}
	}
	if c := abre(); c != http.StatusForbidden {
		t.Fatalf("só o cookie abriu o terminal: %d", c)
	}
	if w := reqSessao(h, "POST", "/api/elevate", sid, `{"password":"errada"}`); w.Code != 403 {
		t.Fatalf("senha errada: %d", w.Code)
	}
	if c := abre(); c != http.StatusForbidden {
		t.Fatalf("senha errada elevou: %d", c)
	}
	if w := reqSessao(h, "POST", "/api/elevate", sid, `{"password":"`+senhaSessao+`"}`); w.Code != 200 {
		t.Fatalf("senha certa: %d %s", w.Code, w.Body)
	}
	// passou pela porta da senha: agora o erro é o do servidor inexistente
	if c := abre(); c != http.StatusNotFound {
		t.Fatalf("depois da senha: %d", c)
	}
}

// Sem a senha, o htop aceita navegar e sair; "k", F9 ou um comando não chegam ao servidor.
func TestSegurancaTerminalLeituraNaoRecebeTeclas(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	port, hk, cmds := sshEco(t)
	s := &Server{ID: "srv1", Name: "x", Host: "127.0.0.1", Port: port, User: "root", AuthType: "password", HostKey: hk}
	s.PasswordEnc = a.vault.Seal("pw", "srv1:password")
	a.store.UpdateNow(func(d *Data) { d.Servers = append(d.Servers, s) })
	srv := httptest.NewServer(h)
	defer srv.Close()

	ws := abrirTerminalModo(t, srv.URL, a.sess.create(), "htop")
	for _, tecla := range []string{`k\n`, `rm -rf /\n`, `\u001b[20~\n`} {
		ws.send(`{"t":"i","d":"` + tecla + `"}`)
	}
	ws.send(`{"t":"i","d":"q"}`) // permitida: chega, mas sem "\n" o eco não conta comando
	if ws.readUntil("EXEC:", time.Second) || cmds.Load() != 0 {
		t.Fatalf("tecla chegou ao servidor sem a senha: %d %q", cmds.Load(), ws.got.String())
	}

	sid := a.sess.create()
	a.sess.elevate(sid)
	ws2 := abrirTerminalModo(t, srv.URL, sid, "htop")
	ws2.send(`{"t":"i","d":"k\n"}`)
	if !ws2.readUntil("EXEC:k", 5*time.Second) {
		t.Fatalf("com a senha o teclado deveria funcionar: %q", ws2.got.String())
	}
}

func TestViewKeys(t *testing.T) {
	for _, k := range []string{"q", "\x03", "\x1b[A", "\x1b[6~"} {
		if !viewKeys[k] {
			t.Errorf("%q deveria passar", k)
		}
	}
	for _, k := range []string{"k", "r", "F", "\x1b", "\x1b[20~", "\x1b[<0;5;30M", "qk", "\r"} {
		if viewKeys[k] {
			t.Errorf("%q não pode passar sem a senha", k)
		}
	}
}
