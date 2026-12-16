package server

import (
	"strings"
	"testing"
)

func TestSegurancaCadastroExige2FA(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	body := `{"name":"x","host":"127.0.0.1","port":1,"user":"root","auth_type":"password","password":"pw"}`
	w := reqSessao(h, "POST", "/api/servers", sid, body)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "2FA") {
		t.Fatalf("sem 2FA cadastrou: %d %s", w.Code, w.Body)
	}
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnabled = true })
	if w := reqSessao(h, "POST", "/api/servers", sid, body); strings.Contains(w.Body.String(), "2FA") {
		t.Fatalf("com 2FA ainda barrou: %s", w.Body)
	}
}
