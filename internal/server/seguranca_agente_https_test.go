package server

import (
	"strings"
	"testing"
)

// O painel não instala um agente que se recusaria a subir (URL http:// fora da própria máquina).
func TestSegurancaPainelNaoInstalaAgenteComHTTP(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	a.cfg.PublicURL = "http://painel.exemplo.com"
	a.store.UpdateNow(func(d *Data) { d.Servers = append(d.Servers, &Server{ID: "srv1", Name: "x"}) })
	w := reqSessao(h, "POST", "/api/servers/srv1/agent", a.sess.create(), "")
	if w.Code != 422 || !strings.Contains(w.Body.String(), "https://") {
		t.Fatalf("rota do agente: %d %s", w.Code, w.Body)
	}
	// cadastro e edição passam por installAgent: recusa antes de usar a conexão (nil aqui)
	if _, err := a.installAgent(nil, probe{Systemd: true, Arch: "amd64"}, ""); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("installAgent: %v", err)
	}
	a.cfg.PublicURL = "https://painel.exemplo.com"
	if err := a.checkAgentURL(); err != nil {
		t.Fatal(err)
	}
}
