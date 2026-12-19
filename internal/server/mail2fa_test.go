package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Travas do 2FA por e-mail: uso único, prazo, tentativas, fim do código, endereço verificado,
// troca só com senha + app, limite de envio e histórico.

type caixaFalsa struct {
	mu    sync.Mutex
	to    []string
	codes []string
}

var reCodigo = regexp.MustCompile(`código ([0-9]{6})`)

func (c *caixaFalsa) send(cfg MailConfig, pass, subject, body string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.to = append(c.to, cfg.To)
	c.codes = append(c.codes, reCodigo.FindStringSubmatch(subject)[1])
	return nil
}

func (c *caixaFalsa) last(t *testing.T) string {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.codes) == 0 {
		t.Fatal("nenhum e-mail enviado")
	}
	return c.codes[len(c.codes)-1]
}

// appMail: painel com 2FA do app e e-mail já verificado (destino dono@exemplo.com).
func appMail(t *testing.T, verified bool) (*App, http.Handler, *caixaFalsa) {
	t.Helper()
	a, h := appSessao(t, t.TempDir())
	cx := &caixaFalsa{}
	a.mailSend = cx.send
	a.store.UpdateNow(func(d *Data) {
		d.Admin.TOTPEnc, d.Admin.TOTPEnabled = a.vault.Seal(segredoTOTPTeste, "totp"), true
		d.Mail = &MailConfig{Host: "smtp.exemplo.com", Port: 587, TLS: "starttls", User: "u", PassEnc: a.vault.Seal("x", "smtp_pass"),
			From: "painel@exemplo.com", To: "dono@exemplo.com", Verified: verified}
	})
	return a, h, cx
}

func TestEmail2FALoginUsoUnico(t *testing.T) {
	a, h, cx := appMail(t, true)
	// o login precisa do cabeçalho anti-CSRF
	if c := loginSemCSRF(h); c != 403 {
		t.Fatalf("sem X-Sentinela: %d", c)
	}
	w := reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"errada"}`)
	if w.Code != 401 || len(cx.codes) != 0 {
		t.Fatalf("senha errada não pode mandar código: %d, %d enviados", w.Code, len(cx.codes))
	}
	w = reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`)
	if w.Code != 200 || cx.to[0] != "dono@exemplo.com" {
		t.Fatalf("envio: %d %s", w.Code, w.Body)
	}
	code := cx.last(t)
	if c := loginSessao(h, code); c != 200 {
		t.Fatalf("login com o código do e-mail: %d", c)
	}
	if c := loginSessao(h, code); c != 401 {
		t.Fatalf("o mesmo código duas vezes: %d", c)
	}
	// a senha continua obrigatória: código certo com senha errada não entra
	a.mailMu.Lock()
	a.mailSent = nil
	a.mailMu.Unlock()
	reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`)
	w = reqSessao(h, "POST", "/api/login", "", `{"password":"errada","code":"`+cx.last(t)+`"}`)
	if w.Code != 401 {
		t.Fatalf("senha errada + código certo: %d", w.Code)
	}
	var env, uso int
	a.store.View(func(d *Data) {
		for _, e := range d.Events {
			if strings.Contains(e.Detail, "dono@") {
				t.Errorf("endereço completo no histórico: %s", e.Detail)
			}
			if strings.HasPrefix(e.Detail, "Código do 2FA enviado") {
				env++
			}
			if strings.HasPrefix(e.Detail, "Código do 2FA por e-mail aceito") {
				uso++
			}
		}
	})
	if env != 2 || uso != 1 {
		t.Errorf("histórico: %d envios, %d usos", env, uso)
	}
}

const segredoTOTPTeste = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func codigoPasso(t *testing.T, delta int64) string {
	t.Helper()
	sec, err := b32.DecodeString(segredoTOTPTeste)
	if err != nil {
		t.Fatal(err)
	}
	return totpAt(sec, time.Now().Unix()/30+delta)
}

func loginSemCSRF(h http.Handler) int {
	r := httptest.NewRequest("POST", "/api/login/email-code", strings.NewReader(`{"password":"`+senhaSessao+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func loginSessao(h http.Handler, code string) int {
	return reqSessao(h, "POST", "/api/login", "", `{"password":"`+senhaSessao+`","code":"`+code+`"}`).Code
}

func TestEmail2FAPrazoETentativas(t *testing.T) {
	a, h, cx := appMail(t, true)
	reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`)
	code := cx.last(t)
	// vencido
	a.mailMu.Lock()
	a.mailCode.exp = time.Now().Add(-time.Second)
	a.mailMu.Unlock()
	if c := loginSessao(h, code); c != 401 {
		t.Fatalf("código vencido aceito: %d", c)
	}
	// 5 erros (de IPs diferentes, para não esbarrar no limitador por IP) matam o código
	a.mailMu.Lock()
	a.mailSent = nil
	a.mailMu.Unlock()
	reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`)
	code = cx.last(t)
	errado := "000000"
	if code == errado {
		errado = "111111"
	}
	for i := 0; i < mailCodeTries; i++ {
		r := httpReqCSRF(h, "POST", "/api/login", "198.51.100."+strconv.Itoa(40+i), `{"password":"`+senhaSessao+`","code":"`+errado+`"}`)
		if r != 401 {
			t.Fatalf("tentativa errada %d: %d", i, r)
		}
	}
	if r := httpReqCSRF(h, "POST", "/api/login", "198.51.100.99", `{"password":"`+senhaSessao+`","code":"`+code+`"}`); r != 401 {
		t.Fatalf("código certo depois de 5 erros foi aceito: %d", r)
	}
	// limite de envio: um por minuto
	a.mailMu.Lock()
	a.mailSent = nil
	a.mailMu.Unlock()
	reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`)
	if w := reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`); w.Code != 429 {
		t.Fatalf("segundo envio no mesmo minuto: %d", w.Code)
	}
}

func httpReqCSRF(h http.Handler, method, path, ip, body string) int {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Sentinela", "1")
	r.RemoteAddr = ip + ":5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestEmail2FAFimEVerificacao(t *testing.T) {
	a, h, cx := appMail(t, false)
	sid := a.sess.create()
	// e-mail não verificado: não manda código de login
	if w := reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`); w.Code != 422 {
		t.Fatalf("login por e-mail sem verificar: %d", w.Code)
	}
	// segunda porta: mesmo que um código de login exista, sem endereço verificado ele não vale
	if code, msg := a.sendMailCode(MailConfig{To: "dono@exemplo.com", PassEnc: a.vault.Seal("x", "smtp_pass")}, mailLogin, "127.0.0.1"); code != 200 {
		t.Fatalf("envio direto: %d %s", code, msg)
	}
	if c := loginSessao(h, cx.last(t)); c != 401 {
		t.Fatalf("código de login aceito com e-mail não verificado: %d", c)
	}
	a.mailMu.Lock()
	a.mailSent = nil
	a.mailMu.Unlock()
	// trocar o e-mail pede senha + código do APP; código do e-mail não serve para isso
	body := func(totp string) string {
		b, _ := json.Marshal(map[string]any{"host": "smtp.exemplo.com", "port": 587, "tls": "starttls", "user": "u", "pass": "p",
			"from": "painel@exemplo.com", "to": "outro@exemplo.com", "password": senhaSessao, "totp": totp})
		return string(b)
	}
	if w := reqSessao(h, "PUT", "/api/mail", sid, body("")); w.Code != 403 {
		t.Fatalf("trocar e-mail sem código do app: %d %s", w.Code, w.Body)
	}
	if w := reqSessao(h, "PUT", "/api/mail", sid, body(codigoPasso(t, 0))); w.Code != 200 {
		t.Fatalf("trocar e-mail: %d %s", w.Code, w.Body)
	}
	verif := cx.last(t)
	if cx.to[len(cx.to)-1] != "outro@exemplo.com" {
		t.Fatalf("código de verificação foi para %v", cx.to)
	}
	// o código de verificação não serve para entrar
	if c := loginSessao(h, verif); c != 401 {
		t.Fatalf("código de verificação aceito no login: %d", c)
	}
	if w := reqSessao(h, "POST", "/api/mail/verify", sid, `{"code":"`+verif+`"}`); w.Code != 200 {
		t.Fatalf("verificar: %d %s", w.Code, w.Body)
	}
	// verificado: o e-mail novo recebe o código de login, que não serve para trocar o e-mail
	a.mailMu.Lock()
	a.mailSent = nil
	a.mailMu.Unlock()
	reqSessao(h, "POST", "/api/login/email-code", "", `{"password":"`+senhaSessao+`"}`)
	login := cx.last(t)
	if w := reqSessao(h, "PUT", "/api/mail", sid, body(login)); w.Code != 403 {
		t.Fatalf("trocar e-mail com código do e-mail: %d %s", w.Code, w.Body)
	}
	if c := loginSessao(h, login); c != 200 {
		t.Fatalf("login com o endereço novo: %d", c)
	}
	// a senha do SMTP fica cifrada e não volta na leitura
	w := reqSessao(h, "GET", "/api/mail", sid, "")
	if strings.Contains(w.Body.String(), "pass_enc") || !strings.Contains(w.Body.String(), `"has_pass":true`) {
		t.Errorf("GET /api/mail: %s", w.Body)
	}
}
