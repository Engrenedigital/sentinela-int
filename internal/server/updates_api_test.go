package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Travas da API de atualizações (chaves snt_), do 2FA em produção e da auditoria.

const segredoTOTPTeste = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func codigoPasso(t *testing.T, delta int64) string {
	t.Helper()
	sec, err := b32.DecodeString(segredoTOTPTeste)
	if err != nil {
		t.Fatal(err)
	}
	return totpAt(sec, time.Now().Unix()/30+delta)
}

// appAPI: painel com 2FA ligado, dois servidores (produção e CI) que não respondem SSH
// (127.0.0.1:1) — passar das travas aparece como erro de conexão (422), não como 401/403.
func appAPI(t *testing.T) (*App, http.Handler) {
	t.Helper()
	a, h := appSessao(t, t.TempDir())
	a.store.UpdateNow(func(d *Data) {
		d.Admin.TOTPEnc, d.Admin.TOTPEnabled = a.vault.Seal(segredoTOTPTeste, "totp"), true
		d.Servers = []*Server{
			{ID: "prod", Name: "producao", Host: "127.0.0.1", Port: 1, User: "root", AuthType: "password", Privilege: "root"},
			{ID: "ci", Name: "testes", Host: "127.0.0.1", Port: 1, User: "root", AuthType: "password", Privilege: "root", UpdatesNoTOTP: true},
		}
	})
	return a, h
}

// novaChave grava uma chave direto no store (a criação pela tela tem teste próprio).
func novaChave(a *App, mut func(k *APIKey)) string {
	secret := apiKeyPrefix + randHex(24)
	k := &APIKey{ID: randHex(4), Name: "teste", Hash: sha256Hex(secret), Scopes: []string{scopeRead, scopeApply},
		Servers: []string{"prod", "ci"}, IPs: []string{"198.51.100.0/24"}, CreatedAt: time.Now()}
	exp := time.Now().Add(24 * time.Hour)
	k.ExpiresAt = &exp
	if mut != nil {
		mut(k)
	}
	a.store.UpdateNow(func(d *Data) { d.APIKeys = append(d.APIKeys, k) })
	return secret
}

func reqChave(h http.Handler, method, path, token, ip, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.RemoteAddr = ip + ":5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func aplicarBody(a *App, server, totp string) string {
	id := a.rememberPreview(server, updPreview{Packages: []updPkg{{Name: "rsync", Security: true}, {Name: "docker-ce"}}}, true)
	b, _ := json.Marshal(map[string]any{"preview_id": id, "packages": []string{"rsync"}, "reason": "teste", "totp": totp})
	return string(b)
}

func TestAPIChaveTravas(t *testing.T) {
	a, h := appAPI(t)
	boa := novaChave(a, nil)
	soLer := novaChave(a, func(k *APIKey) { k.Scopes = []string{scopeRead} })
	soCI := novaChave(a, func(k *APIKey) { k.Servers = []string{"ci"} })
	vencida := novaChave(a, func(k *APIKey) { e := time.Now().Add(-time.Minute); k.ExpiresAt = &e })
	semPrazo := novaChave(a, func(k *APIKey) { k.ExpiresAt = nil })
	revogada := novaChave(a, func(k *APIKey) { t := time.Now(); k.RevokedAt = &t })
	const ip, fora = "198.51.100.7", "203.0.113.9"

	casos := []struct {
		nome, method, path, token, ip, body string
		want                                int
	}{
		{"sem chave", "GET", "/api/v1/updates", "", ip, "", 401},
		{"chave inventada", "GET", "/api/v1/updates", apiKeyPrefix + strings.Repeat("a", 48), ip, "", 401},
		{"vencida", "GET", "/api/v1/updates", vencida, ip, "", 401},
		{"revogada", "GET", "/api/v1/updates", revogada, ip, "", 401},
		{"IP fora da lista", "GET", "/api/v1/updates", boa, fora, "", 403},
		{"sem escopo de aplicar", "POST", "/api/v1/servers/ci/updates/apply", soLer, ip, aplicarBody(a, "ci", ""), 403},
		{"servidor fora da chave", "GET", "/api/v1/servers/prod/updates/status", soCI, ip, "", 403},
		{"ok: lista", "GET", "/api/v1/updates", boa, ip, "", 200},
		{"ok: sem prazo", "GET", "/api/v1/updates", semPrazo, ip, "", 200},
		{"sem prazo ainda exige o IP", "GET", "/api/v1/updates", semPrazo, fora, "", 403},
	}
	for _, c := range casos {
		if w := reqChave(h, c.method, c.path, c.token, c.ip, c.body); w.Code != c.want {
			t.Errorf("%s: %d %s (esperado %d)", c.nome, w.Code, w.Body, c.want)
		}
	}
	// a sessão do painel (cookie) não abre a API de agentes
	sid := a.sess.create()
	if w := reqSessao(h, "GET", "/api/v1/updates", sid, ""); w.Code != 401 {
		t.Errorf("cookie na /api/v1: %d", w.Code)
	}
	// a chave não abre as rotas da tela (terminal, credenciais, servidores)
	for _, p := range []string{"/api/servers", "/api/servers/prod/updates/status"} {
		if w := reqChave(h, "GET", p, boa, ip, ""); w.Code != 401 {
			t.Errorf("chave em %s: %d", p, w.Code)
		}
	}
	// a lista só traz os servidores da chave
	w := reqChave(h, "GET", "/api/v1/updates", soCI, ip, "")
	if !strings.Contains(w.Body.String(), `"id":"ci"`) || strings.Contains(w.Body.String(), `"id":"prod"`) {
		t.Errorf("lista de chave só-CI: %s", w.Body)
	}
	// toda negação ficou na auditoria
	list, _ := readAudit(a.auditPath())
	neg := 0
	for _, e := range list {
		if e.Action == "negado" {
			neg++
		}
	}
	if neg < 6 {
		t.Errorf("negações na auditoria: %d (esperado >= 6)", neg)
	}
	// o segredo nunca vai para o arquivo de dados
	a.store.Flush()
	raw, _ := os.ReadFile(a.store.path)
	if strings.Contains(string(raw), boa) {
		t.Error("segredo da chave gravado em claro no sentinela.json")
	}
}

func TestAPIAplicarProducaoExige2FA(t *testing.T) {
	a, h := appAPI(t)
	chave := novaChave(a, nil)
	const ip = "198.51.100.8"
	ap := func(server, totp string) *httptest.ResponseRecorder {
		return reqChave(h, "POST", "/api/v1/servers/"+server+"/updates/apply", chave, ip, aplicarBody(a, server, totp))
	}
	if w := ap("prod", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "need_totp") {
		t.Fatalf("produção sem 2FA: %d %s (esperado 403 need_totp)", w.Code, w.Body)
	}
	if w := ap("prod", "000000"); w.Code != 403 {
		t.Fatalf("produção com código errado: %d %s", w.Code, w.Body)
	}
	if w := ap("prod", codigoPasso(t, 0)); w.Code != 422 {
		t.Fatalf("produção com código certo devia passar das travas e falhar no SSH (422): %d %s", w.Code, w.Body)
	}
	if w := ap("prod", codigoPasso(t, 0)); w.Code != 403 {
		t.Fatalf("o mesmo código usado duas vezes: %d %s", w.Code, w.Body)
	}
	// servidor de CI marcado pelo dono: passa sem código
	if w := ap("ci", ""); w.Code != 422 {
		t.Fatalf("CI sem código: %d %s (esperado passar das travas)", w.Code, w.Body)
	}
	// pela tela, com a senha, produção também exige o 2FA
	sid := a.sess.create()
	body := `{"password":"` + senhaSessao + `","packages":["rsync"]}`
	if w := reqSessao(h, "POST", "/api/servers/prod/updates/apply", sid, body); w.Code != 403 || !strings.Contains(w.Body.String(), "need_totp") {
		t.Fatalf("tela, produção sem 2FA: %d %s", w.Code, w.Body)
	}
	// 2FA desligado no painel: produção não aceita aplicar
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnabled = false })
	if w := ap("prod", codigoPasso(t, 1)); w.Code != 403 || !strings.Contains(w.Body.String(), "need_totp_setup") {
		t.Fatalf("2FA desligado: %d %s", w.Code, w.Body)
	}
}

func TestAPIAplicarSoDaPrevia(t *testing.T) {
	a, h := appAPI(t)
	chave := novaChave(a, nil)
	const ip = "198.51.100.9"
	id := a.rememberPreview("ci", updPreview{Packages: []updPkg{{Name: "rsync"}}}, true)
	post := func(body string) *httptest.ResponseRecorder {
		return reqChave(h, "POST", "/api/v1/servers/ci/updates/apply", chave, ip, body)
	}
	if w := post(`{"preview_id":"outra","packages":["rsync"],"reason":"x"}`); w.Code != 409 || !strings.Contains(w.Body.String(), "prévia mais recente") {
		t.Errorf("preview_id errado: %d %s", w.Code, w.Body)
	}
	if w := post(`{"preview_id":"` + id + `","packages":["openssh-server"],"reason":"x"}`); w.Code != 422 || !strings.Contains(w.Body.String(), "não está na prévia") {
		t.Errorf("pacote fora da prévia: %d %s", w.Code, w.Body)
	}
	if w := post(`{"preview_id":"` + id + `","packages":["rsync"]}`); w.Code != 422 || !strings.Contains(w.Body.String(), "motivo") {
		t.Errorf("sem motivo: %d %s", w.Code, w.Body)
	}
	if w := post(`{"preview_id":"` + id + `","packages":["-y; reboot"],"reason":"x"}`); w.Code != 422 || !strings.Contains(w.Body.String(), "inválido") {
		t.Errorf("nome de pacote malicioso: %d %s", w.Code, w.Body)
	}
	if w := post(`{"preview_id":"` + id + `","packages":["rsync"],"reason":"x"}`); w.Code != 422 || strings.Contains(w.Body.String(), "prévia") {
		t.Errorf("prévia certa devia chegar ao SSH: %d %s", w.Code, w.Body)
	}
	c, _ := a.lastPreview("ci")
	c.At = time.Now().Add(-3 * time.Hour)
	a.previews.Store("ci", c)
	if w := post(`{"preview_id":"` + id + `","packages":["rsync"],"reason":"x"}`); w.Code != 409 || !strings.Contains(w.Body.String(), "2 horas") {
		t.Errorf("prévia velha: %d %s", w.Code, w.Body)
	}
}

func TestAPIChaveCriacaoExigeSenhaE2FA(t *testing.T) {
	a, h := appAPI(t)
	sid := a.sess.create()
	base := `"name":"claude","scopes":["updates:apply"],"servers":["ci"],"ips":["198.51.100.10"],"days":7`
	if w := reqSessao(h, "POST", "/api/apikeys", sid, `{`+base+`,"totp":"`+codigoPasso(t, 0)+`"}`); w.Code != 403 {
		t.Fatalf("sem senha: %d %s", w.Code, w.Body)
	}
	if w := reqSessao(h, "POST", "/api/apikeys", sid, `{`+base+`,"password":"`+senhaSessao+`"}`); w.Code != 403 || !strings.Contains(w.Body.String(), "need_totp") {
		t.Fatalf("sem 2FA: %d %s", w.Code, w.Body)
	}
	ruins := []map[string]any{{"days": 60}, {"days": 0}, {"days": 0, "no_expiry": false}, {"ips": []string{}}, {"ips": []string{"0.0.0.0/0"}}, {"ips": []string{"nao-e-ip"}},
		{"servers": []string{}}, {"servers": []string{"inexistente"}}, {"scopes": []string{"root"}}, {"name": ""}}
	for _, ruim := range ruins {
		m := map[string]any{"name": "claude", "scopes": []string{"updates:read"}, "servers": []string{"ci"}, "ips": []string{"198.51.100.10"},
			"days": 7, "password": senhaSessao, "totp": codigoPasso(t, 0)}
		for k, v := range ruim {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		if w := reqSessao(h, "POST", "/api/apikeys", sid, string(b)); w.Code != 422 {
			t.Errorf("%v: %d %s (esperado 422)", ruim, w.Code, w.Body)
		}
	}
	w := reqSessao(h, "POST", "/api/apikeys", sid, `{`+base+`,"password":"`+senhaSessao+`","totp":"`+codigoPasso(t, 1)+`"}`)
	if w.Code != 200 {
		t.Fatalf("criação válida: %d %s", w.Code, w.Body)
	}
	var out struct{ Secret string }
	json.Unmarshal(w.Body.Bytes(), &out)
	if !strings.HasPrefix(out.Secret, "snt_") || len(out.Secret) != 52 {
		t.Fatalf("segredo: %q", out.Secret)
	}
	// aplicar implica ler; a chave nova funciona do IP dela
	if w := reqChave(h, "GET", "/api/v1/updates", out.Secret, "198.51.100.10", ""); w.Code != 200 {
		t.Fatalf("chave nova: %d %s", w.Code, w.Body)
	}
	// sem prazo: vale até revogar; revogada, para na hora
	w = reqSessao(h, "POST", "/api/apikeys", sid, `{"name":"sem prazo","scopes":["updates:read"],"servers":["ci"],"ips":["198.51.100.10"],"no_expiry":true,"password":"`+senhaSessao+`","totp":"`+codigoPasso(t, -1)+`"}`)
	if w.Code != 403 { // o passo -1 é anterior ao já usado: recusado
		t.Fatalf("código de passo antigo aceito: %d %s", w.Code, w.Body)
	}
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPLast = 0 })
	w = reqSessao(h, "POST", "/api/apikeys", sid, `{"name":"sem prazo","scopes":["updates:read"],"servers":["ci"],"ips":["198.51.100.10"],"no_expiry":true,"password":"`+senhaSessao+`","totp":"`+codigoPasso(t, 0)+`"}`)
	var sp struct {
		ID, Secret string
		ExpiresAt  *time.Time `json:"expires_at"`
	}
	json.Unmarshal(w.Body.Bytes(), &sp)
	if w.Code != 200 || sp.ExpiresAt != nil {
		t.Fatalf("criação sem prazo: %d %s", w.Code, w.Body)
	}
	if w := reqChave(h, "GET", "/api/v1/updates", sp.Secret, "198.51.100.10", ""); w.Code != 200 {
		t.Fatalf("chave sem prazo: %d %s", w.Code, w.Body)
	}
	if w := reqSessao(h, "POST", "/api/apikeys/"+sp.ID+"/revoke", sid, `{}`); w.Code != 200 {
		t.Fatalf("revogar: %d %s", w.Code, w.Body)
	}
	if w := reqChave(h, "GET", "/api/v1/updates", sp.Secret, "198.51.100.10", ""); w.Code != 401 {
		t.Fatalf("chave sem prazo revogada ainda vale: %d %s", w.Code, w.Body)
	}
	// cada chave só vê na auditoria as próprias chamadas
	if w := reqChave(h, "GET", "/api/v1/audit", out.Secret, "198.51.100.10", ""); w.Code != 200 || strings.Contains(w.Body.String(), sp.ID) || !strings.Contains(w.Body.String(), `"acao":"listar"`) {
		t.Errorf("auditoria pela chave: %d %s", w.Code, w.Body)
	}
	// a lista da tela não devolve o hash
	if w := reqSessao(h, "GET", "/api/apikeys", sid, ""); strings.Contains(w.Body.String(), `"hash"`) {
		t.Errorf("lista expõe o hash: %s", w.Body)
	}
	// tirar a exigência do 2FA de um servidor pede senha e 2FA
	if w := reqSessao(h, "PUT", "/api/servers/prod/updates-policy", sid, `{"no_totp":true}`); w.Code != 403 {
		t.Errorf("política sem senha: %d %s", w.Code, w.Body)
	}
}

// No limite, as chaves revogadas e vencidas dão lugar à nova; as ativas, nunca.
func TestAPIChaveLimite(t *testing.T) {
	a, h := appAPI(t)
	sid := a.sess.create()
	for i := 0; i < maxAPIKeys; i++ {
		novaChave(a, nil)
	}
	criar := func() int {
		a.store.UpdateNow(func(d *Data) { d.Admin.TOTPLast = 0 })
		return reqSessao(h, "POST", "/api/apikeys", sid, `{"name":"nova","scopes":["updates:read"],"servers":["ci"],"ips":["198.51.100.10"],"days":1,"password":"`+senhaSessao+`","totp":"`+codigoPasso(t, 0)+`"}`).Code
	}
	if c := criar(); c != 422 {
		t.Fatalf("limite de chaves ativas: %d (esperado 422)", c)
	}
	a.store.UpdateNow(func(d *Data) { n := time.Now(); d.APIKeys[0].RevokedAt = &n })
	if c := criar(); c != 200 {
		t.Fatalf("com uma revogada devia caber: %d", c)
	}
	a.store.View(func(d *Data) {
		if len(d.APIKeys) != maxAPIKeys {
			t.Fatalf("chaves: %d", len(d.APIKeys))
		}
	})
}

func TestAuditoriaSoAcrescimo(t *testing.T) {
	a, h := appAPI(t)
	chave := novaChave(a, nil)
	for i := 0; i < 3; i++ {
		reqChave(h, "GET", "/api/v1/updates", chave, "198.51.100.11", "")
	}
	reqChave(h, "GET", "/api/v1/updates", "", "198.51.100.11", "")
	list, err := readAudit(a.auditPath())
	if err != nil || len(list) != 4 || verifyAudit(list) != -1 {
		t.Fatalf("auditoria: %d linhas, err=%v, quebra=%d", len(list), err, verifyAudit(list))
	}
	// painel reiniciado: continua a cadeia, não reescreve
	b := &App{store: a.store, vault: a.vault}
	b.auditWrite(AuditEntry{Action: "teste", Actor: "painel", Result: "ok"})
	list, _ = readAudit(a.auditPath())
	if len(list) != 5 || verifyAudit(list) != -1 {
		t.Fatalf("depois de reiniciar: %d linhas, quebra=%d", len(list), verifyAudit(list))
	}
	// editar uma linha (ex.: apagar o IP de uma negação) quebra a cadeia naquela linha
	raw, _ := os.ReadFile(a.auditPath())
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	orig := slices.Clone(lines)
	lines[3] = strings.Replace(lines[3], "198.51.100.11", "10.0.0.1", 1)
	os.WriteFile(a.auditPath(), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	list, _ = readAudit(a.auditPath())
	if i := verifyAudit(list); i != 3 {
		t.Fatalf("adulteração não detectada na linha 3: %d", i)
	}
	// apagar uma linha do meio também quebra
	os.WriteFile(a.auditPath(), []byte(strings.Join(append(orig[:1:1], orig[2:]...), "\n")+"\n"), 0o600)
	list, _ = readAudit(a.auditPath())
	if verifyAudit(list) == -1 {
		t.Fatal("linha apagada não detectada")
	}
	// a rota da tela informa a cadeia quebrada
	sid := a.sess.create()
	if w := reqSessao(h, "GET", "/api/audit", sid, ""); !strings.Contains(w.Body.String(), `"chain_ok":false`) {
		t.Errorf("/api/audit: %s", w.Body)
	}
}

// A lista não pode parecer "em dia" quando ninguém mediu, nem dar o total de uma prévia só de segurança como se fosse tudo.
func TestAPIListaDizOQueNaoMediu(t *testing.T) {
	a, h := appAPI(t)
	chave := novaChave(a, nil)
	ver := func() map[string]any {
		w := reqChave(h, "GET", "/api/v1/updates", chave, "198.51.100.9", "")
		var out struct{ Servers []map[string]any }
		if json.Unmarshal(w.Body.Bytes(), &out); w.Code != 200 {
			t.Fatalf("lista: %d %s", w.Code, w.Body)
		}
		for _, s := range out.Servers {
			if s["id"] == "ci" {
				return s
			}
		}
		t.Fatal("servidor ci fora da lista")
		return nil
	}
	s := ver()
	if v, ok := s["last_preview"]; !ok || v != nil || !strings.Contains(fmt.Sprint(s["note"]), "não medidas") {
		t.Errorf("sem prévia devia dizer que não mediu: %v", s)
	}
	pk := []updPkg{{Name: "perl", Security: true}}
	a.rememberPreview("ci", updPreview{Packages: pk}, false)
	s = ver()
	if _, ok := s["last_preview"].(map[string]any)["total"]; ok || !strings.Contains(fmt.Sprint(s["note"]), "só olhou segurança") {
		t.Errorf("prévia de segurança não pode dar total: %v", s)
	}
	a.rememberPreview("ci", updPreview{Packages: append(pk, updPkg{Name: "tmux"})}, true)
	s = ver()
	if fmt.Sprint(s["last_preview"].(map[string]any)["total"]) != "2" || s["note"] != nil {
		t.Errorf("prévia completa: %v", s)
	}
}
