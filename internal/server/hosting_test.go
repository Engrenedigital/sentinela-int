package server

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const sLine = "@S\t/home/u/domains/a.com/public_html\thttps://a.com\t200\t8.3\t6.9\t7.2\tacf,1.0,1.1;woo,9.0,9.1;\ttema,1,2;\t\n"

func TestHospedagemLeMedicao(t *testing.T) {
	out := "aviso do servidor\n" + sLine +
		"@S\t/home/u/b\thttps://b.com\t200\t8.3\t\t\t\t\tnão consegui ler os plugins\n" +
		"@S\t/home/u/../etc\thttps://x\t200\t8\t7\t\t\t\t\n" + // caminho com ..
		"@S\t/home/u/$(id)\thttps://x\t200\t8\t7\t\t\t\t\n" +
		"@S\t/home/u/c\tjavascript:alert(1)\t200\t8.3\t7.2\t\t<b>,1,2;\t\t\n"
	s, done := parseSites(out, time.Now())
	if done || len(s) != 3 {
		t.Fatalf("done=%v sites=%+v", done, s)
	}
	if s[1].Path != "/home/u/c" && s[0].Path != "/home/u/b" {
		t.Fatalf("ordem: %+v", s)
	}
	a := s[2]
	if a.CoreNew != "7.2" || len(a.Plugins) != 2 || a.Plugins[1] != (SiteUpd{"woo", "9.0", "9.1"}) || len(a.Themes) != 1 || !a.pending() {
		t.Fatalf("a.com: %+v", a)
	}
	if s[0].Err == "" || s[1].URL != "" || len(s[1].Plugins) != 0 {
		t.Fatalf("valores fora do formato passaram: %+v", s[:2])
	}
	if _, done := parseSites(out+"@FIM\n", time.Now()); !done {
		t.Fatal("não viu o fim")
	}
}

func TestHospedagemAndamento(t *testing.T) {
	log := "@E\t/home/u/a\tconferindo\nUpdating…\n@R\t/home/u/a\tvoltou\tquebrou\n"
	if j := parseHostingJob("@RODANDO\t1\n" + log); !j.Running || j.Interrupted || j.Sites[0].Result != "voltou" {
		t.Fatalf("%+v", j)
	}
	if j := parseHostingJob("@RODANDO\t1\n" + log + "de https://loja.com/v2/" + strings.Repeat("passe", 20) + "\n"); strings.Contains(j.Log, "passepasse") {
		t.Fatal("o passe do download apareceu no registro")
	}
	if j := parseHostingJob("@PARADO\t1\n" + log); !j.Interrupted {
		t.Fatal("processo morto antes do fim tem de aparecer como interrompido")
	}
	if j := parseHostingJob("@PARADO\t1\n" + log + "@FIM\n"); j.Interrupted || j.Running {
		t.Fatalf("%+v", j)
	}
}

func TestHospedagemLogAntigoNaoDesfazMedicao(t *testing.T) {
	a, _ := appSessao(t, t.TempDir())
	tried := time.Unix(2000, 0)
	a.store.Update(func(d *Data) {
		d.Hostings = []*Hosting{{ID: "h1", ScanTried: &tried, Sites: []Site{{Path: "/home/u/domains/a.com/public_html", Core: "7.2"}}}}
	})
	a.mergeJob("h1", "@PARADO\t1000\n"+sLine)
	if h, _ := a.getHosting("h1"); h.Sites[0].Core != "7.2" {
		t.Fatal("log antigo sobrescreveu a medição nova")
	}
	a.mergeJob("h1", "@PARADO\t3000\n"+sLine)
	if h, _ := a.getHosting("h1"); h.Sites[0].Core != "6.9" {
		t.Fatal("medição nova não entrou")
	}
}

func TestHospedagemAtualizarExigeSenha2FAeSiteMedido(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	a.store.Update(func(d *Data) {
		d.Admin.TOTPEnc, d.Admin.TOTPEnabled = a.vault.Seal("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "totp"), true
		d.Hostings = []*Hosting{{ID: "h1", Name: "x", KeyEnc: "segredo-cifrado", Sites: []Site{{Path: "/home/u/a"}}}}
	})
	sid := a.sess.create()
	call := func(method, path, body string, logged bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Sentinela", "1")
		if logged {
			r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: sid})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("POST", "/api/hostings/h1/update", `{"sites":["/home/u/a"]}`, false); w.Code != 401 {
		t.Fatalf("sem login: %d", w.Code)
	}
	if w := call("POST", "/api/hostings/h1/update", `{"password":"`+senhaSessao+`","sites":["/home/u/outro"]}`, true); w.Code != 422 {
		t.Fatalf("site não medido: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/api/hostings/h1/update", `{"password":"errada","sites":["/home/u/a"]}`, true); w.Code != 403 {
		t.Fatalf("senha errada: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/api/hostings/h1/update", `{"password":"`+senhaSessao+`","sites":["/home/u/a"]}`, true); w.Code != 403 || !strings.Contains(w.Body.String(), "2FA") {
		t.Fatalf("sem 2FA: %d %s", w.Code, w.Body)
	}
	if w := call("GET", "/api/hostings/h1", "", true); w.Code != 200 || strings.Contains(w.Body.String(), "segredo-cifrado") {
		t.Fatalf("a resposta não pode levar a credencial: %d %s", w.Code, w.Body)
	}
}

func TestHospedagemScriptValido(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("sem bash")
	}
	c := exec.Command(bash, "-n")
	c.Stdin = strings.NewReader(hostingScript)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
