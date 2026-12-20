package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func obsBody(notes, base string) string {
	b, _ := json.Marshal(map[string]string{"notes": notes, "base": base})
	return string(b)
}

// obsApp: painel com um servidor e um serviço, cada um com a sua rota de observação.
func obsApp(t *testing.T, dir string) (*App, http.Handler, string) {
	t.Helper()
	a, h := appSessao(t, dir)
	a.store.UpdateNow(func(d *Data) {
		d.Servers = []*Server{{ID: "s1", Name: "api", Host: "203.0.113.5", Port: 22, User: "root", AuthType: "key",
			PasswordEnc: "cifrada", KeyEnc: "chave", Tags: []string{"prod"}, Notes: "nota curta"}}
		d.canvas().Services = []*Service{{ID: "svc:abc", Name: "banco", Kind: "db", Port: 5432, Notes: "nota curta"}}
	})
	return a, h, a.sess.create()
}

var obsRotas = []string{"/api/servers/s1/notes", "/api/canvas/services/abc/notes"}

// obsGravado devolve os dois registros em JSON, sem o campo de observação, e as duas observações.
func obsGravado(a *App) (resto string, notas [2]string) {
	a.store.View(func(d *Data) {
		s, c := *d.Servers[0], *d.canvas().Services[0]
		notas = [2]string{s.Notes, c.Notes}
		s.Notes, c.Notes = "", ""
		b, _ := json.Marshal([]any{s, c})
		resto = string(b)
	})
	return
}

func TestObsGravaVariasLinhasEPersiste(t *testing.T) {
	dir := t.TempDir()
	a, h, sid := obsApp(t, dir)
	antes, _ := obsGravado(a)
	for _, rota := range obsRotas {
		w := reqSessao(h, "PUT", rota, sid, obsBody("sistemas:\r\n\t- texto reservado\r\n\r\n- site  \r\n\n ", "nota curta"))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", rota, w.Code, w.Body)
		}
	}
	const quer = "sistemas:\n\t- texto reservado\n\n- site"
	depois, notas := obsGravado(a)
	if notas != [2]string{quer, quer} {
		t.Fatalf("notas: %q", notas)
	}
	if antes != depois {
		t.Fatalf("outros campos mudaram:\n%s\n%s", antes, depois)
	}
	n := 0
	a.store.View(func(d *Data) {
		for _, e := range d.Events {
			if strings.HasPrefix(e.Detail, "Observação alterada") {
				n++
			}
			if strings.Contains(e.Detail, "texto reservado") {
				t.Fatalf("histórico copiou o texto: %q", e.Detail)
			}
		}
	})
	if n != 2 {
		t.Fatalf("eventos no histórico: %d", n)
	}
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, notas = obsGravado(&App{store: st}); notas != [2]string{quer, quer} {
		t.Fatalf("depois de reabrir: %q", notas)
	}
}

func TestObsBaseVelhaNaoSobrescreve(t *testing.T) {
	a, h, sid := obsApp(t, t.TempDir())
	for i, rota := range obsRotas {
		w := reqSessao(h, "PUT", rota, sid, obsBody("minha", "texto velho"))
		if w.Code != 409 || !strings.Contains(w.Body.String(), msgObsMudou) || !strings.Contains(w.Body.String(), `"notes":"nota curta"`) {
			t.Fatalf("%s: %d %s", rota, w.Code, w.Body)
		}
		if _, notas := obsGravado(a); notas[i] != "nota curta" {
			t.Fatalf("%s sobrescreveu: %q", rota, notas[i])
		}
	}
}

func TestObsRecusas(t *testing.T) {
	a, h, sid := obsApp(t, t.TempDir())
	for i, rota := range obsRotas {
		for nome, texto := range map[string]string{"longa": strings.Repeat("é", maxObs+1), "nulo": "a\x00b", "esc": "a\x1b[31m", "cr solto": "a\rb", "C1": "a\u0085b"} {
			if w := reqSessao(h, "PUT", rota, sid, obsBody(texto, "nota curta")); w.Code != 422 {
				t.Fatalf("%s %s: %d %s", rota, nome, w.Code, w.Body)
			}
		}
		if w := reqSessao(h, "PUT", rota, sid, `{"notes":"x"}`); w.Code != 400 {
			t.Fatalf("%s sem base: %d", rota, w.Code)
		}
		if w := reqSessao(h, "PUT", rota, "", obsBody("x", "nota curta")); w.Code != 401 {
			t.Fatalf("%s sem login: %d", rota, w.Code)
		}
		r := httptest.NewRequest("PUT", rota, strings.NewReader(obsBody("x", "nota curta"))) // sem X-Sentinela
		r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: sid})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s sem cabeçalho anti-CSRF: %d", rota, w.Code)
		}
		if _, notas := obsGravado(a); notas[i] != "nota curta" {
			t.Fatalf("%s gravou em pedido recusado: %q", rota, notas[i])
		}
		// no limite exato passa (conta runas, não bytes)
		if w := reqSessao(h, "PUT", rota, sid, obsBody(strings.Repeat("é", maxObs), "nota curta")); w.Code != 200 {
			t.Fatalf("%s no limite: %d %s", rota, w.Code, w.Body)
		}
	}
	for _, rota := range []string{"/api/servers/nao/notes", "/api/canvas/services/nao/notes"} {
		if w := reqSessao(h, "PUT", rota, sid, obsBody("x", "")); w.Code != 404 {
			t.Fatalf("%s: %d", rota, w.Code)
		}
	}
}

func TestObsNosCadastros(t *testing.T) {
	in := serverInput{Host: "h.exemplo", User: "root", AuthType: "panel_key", Notes: "a\r\nb  \n"}
	if msg := in.clean(); msg != "" || in.Notes != "a\nb" {
		t.Fatalf("clean: %q %q", msg, in.Notes)
	}
	in.Notes = strings.Repeat("x", maxObs+1)
	if in.clean() == "" {
		t.Fatal("cadastro aceitou observação longa")
	}
	_, h, sid := obsApp(t, t.TempDir())
	salvar := func(notes string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(Service{ID: "svc:abc", Name: "banco", Kind: "db", Notes: notes})
		return reqSessao(h, "POST", "/api/canvas/services", sid, string(b))
	}
	if w := salvar("a\r\n" + strings.Repeat("é", maxObs-2)); w.Code != 200 || !strings.Contains(w.Body.String(), `"notes":"a\né`) {
		t.Fatalf("serviço: %d %.80s", w.Code, w.Body)
	}
	if w := salvar(strings.Repeat("x", maxObs+1)); w.Code != 422 {
		t.Fatalf("serviço longo: %d", w.Code)
	}
}

// Formulários completos: servidor (PUT) e serviço (POST) abertos com "nota curta".
func obsForms(notes string, base *string) map[string][3]string {
	srv := map[string]any{"name": "renomeado", "host": "203.0.113.5", "port": 22, "user": "root", "auth_type": "key", "tags": []string{"prod"}, "notes": notes}
	svc := map[string]any{"id": "svc:abc", "name": "renomeado", "kind": "db", "port": 5432, "notes": notes}
	if base != nil {
		srv["notes_base"], svc["notes_base"] = *base, *base
	}
	a, _ := json.Marshal(srv)
	b, _ := json.Marshal(svc)
	return map[string][3]string{"servidor": {"PUT", "/api/servers/s1", string(a)}, "serviço": {"POST", "/api/canvas/services", string(b)}}
}

// obsNomeNota devolve nome e observação do registro que o formulário edita.
func obsNomeNota(a *App, qual string) (nome, nota string) {
	a.store.View(func(d *Data) {
		if qual == "servidor" {
			nome, nota = d.Servers[0].Name, d.Servers[0].Notes
		} else {
			nome, nota = d.canvas().Services[0].Name, d.canvas().Services[0].Notes
		}
	})
	return
}

func TestObsFormularioCompleto(t *testing.T) {
	aberta := "nota curta"
	for _, c := range []struct {
		caso, gravada, form string
		base                *string
		codigo              int
		quer                string
	}{
		{"não mexeu: mantém a nova", "nota nova", "nota curta", &aberta, 200, "nota nova"},
		{"mexeu sozinho", "nota curta", "minha", &aberta, 200, "minha"},
		{"os dois mexeram", "nota nova", "minha", &aberta, 409, "nota nova"},
		{"sem notes_base", "nota nova", "minha", nil, 200, "minha"},
	} {
		for qual, req := range obsForms(c.form, c.base) {
			a, h, sid := obsApp(t, t.TempDir())
			a.store.UpdateNow(func(d *Data) {
				d.Servers[0].PasswordEnc, d.Servers[0].KeyEnc = "", "" // o PUT decifra a credencial guardada
				d.Servers[0].Notes, d.canvas().Services[0].Notes = c.gravada, c.gravada
			})
			w := reqSessao(h, req[0], req[1], sid, req[2])
			if w.Code != c.codigo {
				t.Fatalf("%s, %s: %d %s", c.caso, qual, w.Code, w.Body)
			}
			nome, nota := obsNomeNota(a, qual)
			if nota != c.quer {
				t.Fatalf("%s, %s: nota %q", c.caso, qual, nota)
			}
			if salvou := nome == "renomeado"; salvou != (c.codigo == 200) {
				t.Fatalf("%s, %s: nome %q", c.caso, qual, nome)
			}
		}
	}
}

// Com destino novo e nota em conflito, o 409 sai antes da senha do painel, do aviso e do SSH.
func TestObsConflitoAntesDoSSH(t *testing.T) {
	a, h, sid := obsApp(t, t.TempDir())
	a.store.UpdateNow(func(d *Data) { d.Servers[0].PasswordEnc, d.Servers[0].KeyEnc = "", "" })
	body := `{"host":"127.0.0.1","port":1,"user":"root","auth_type":"key","notes":"minha","notes_base":"texto velho"}`
	if w := reqSessao(h, "PUT", "/api/servers/s1", sid, body); w.Code != 409 || !strings.Contains(w.Body.String(), `"notes":"nota curta"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a.store.View(func(d *Data) {
		if len(d.Events) != 0 {
			t.Fatalf("gerou evento: %+v", d.Events)
		}
	})
}

// A segunda conferência: a nota mudou enquanto o painel conectava.
func TestObsConflitoNaGravacao(t *testing.T) {
	base := "nota curta"
	in := &serverInput{Notes: "minha", NotesBase: &base}
	for _, destino := range []bool{false, true} {
		old := &Server{Name: "api", Notes: base, AgentTokenHash: "velho", State: "online"}
		upd := *old
		upd.Name, upd.AgentTokenHash = "renomeado", "novo"
		s := *old
		s.Notes = "nota nova"
		if !gravaEdicao(&s, old, &upd, in, destino) || s.Name != "api" || s.Notes != "nota nova" {
			t.Fatalf("gravou em conflito: %+v", s)
		}
		if quer := map[bool]string{false: "novo", true: "velho"}[destino]; s.AgentTokenHash != quer {
			t.Fatalf("destino novo=%v: token %q", destino, s.AgentTokenHash)
		}
	}
}
