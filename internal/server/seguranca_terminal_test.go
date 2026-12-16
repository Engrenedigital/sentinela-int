package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSegurancaTerminalExigeSenha(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	abre := func() int {
		r := httptest.NewRequest("GET", "/ws/terminal?server=nao-existe&mode=shell", nil)
		r.Header.Set("Origin", "http://"+r.Host)
		r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: sid})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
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
