package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Sem gateway escolhido (configurações já salvas), o pedido continua no formato do papi-go.
func TestWhatsAppPapiContinuaIgual(t *testing.T) {
	a := appSetup(t)
	var got struct {
		apikey, token, path string
		body                map[string]any
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.apikey, got.token, got.path = r.Header.Get("apikey"), r.Header.Get("token"), r.URL.Path
		json.NewDecoder(r.Body).Decode(&got.body)
		w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()
	old := safeTransport
	safeTransport = srv.Client().Transport.(*http.Transport) // o teste roda em 127.0.0.1, que o real bloqueia
	defer func() { safeTransport = old }()

	n := Notify{PapiURL: srv.URL, PapiInstance: "avisos", PapiKeyEnc: a.vault.Seal("chave-x", "papi_key"),
		Recipients: []string{"120363000000000000@g.us"}}
	if err := a.sendWhatsApp(n, "oi"); err != nil {
		t.Fatal(err)
	}
	if got.path != "/api/instances/avisos/send-text" || got.apikey != "chave-x" || got.token != "" {
		t.Fatalf("pedido errado: path=%q apikey=%q token=%q", got.path, got.apikey, got.token)
	}
	if len(got.body) != 2 || got.body["jid"] != "120363000000000000@g.us" || got.body["message"] != "oi" {
		t.Fatalf("corpo errado: %v", got.body)
	}
}

// Modo wuzapi: POST /chat/send/text, header token, corpo {Phone, Body}; o JID do grupo vai inteiro.
func TestWhatsAppWuzapi(t *testing.T) {
	a := appSetup(t)
	var tok, apikey, path string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, apikey, path = r.Header.Get("token"), r.Header.Get("apikey"), r.URL.Path
		json.NewDecoder(r.Body).Decode(&body)
		if body["Body"] == "recusar" {
			w.WriteHeader(500)
			w.Write([]byte(`{"code":500,"success":false,"error":"falhou tok-x"}`))
			return
		}
		w.Write([]byte(`{"code":200,"success":true,"data":{"Id":"ABC"}}`))
	}))
	defer srv.Close()
	old := safeTransport
	safeTransport = srv.Client().Transport.(*http.Transport)
	defer func() { safeTransport = old }()

	n := Notify{Provider: providerWuzapi, PapiURL: srv.URL, PapiKeyEnc: a.vault.Seal("tok-x", "papi_key"),
		Recipients: []string{"120363000000000000@g.us"}}
	if err := a.sendWhatsApp(n, "oi"); err != nil {
		t.Fatal(err)
	}
	if path != "/chat/send/text" || tok != "tok-x" || apikey != "" {
		t.Fatalf("pedido errado: path=%q token=%q apikey=%q", path, tok, apikey)
	}
	if body["Phone"] != "120363000000000000@g.us" || body["Body"] != "oi" {
		t.Fatalf("corpo errado: %v", body)
	}
	err := a.sendWhatsApp(n, "recusar")
	if err == nil || strings.Contains(err.Error(), "tok-x") || !strings.Contains(err.Error(), "falhou") {
		t.Fatalf("erro deveria vir sem o token: %v", err)
	}
}

func TestNotifySaveWuzapiSemInstancia(t *testing.T) {
	a := appSetup(t)
	b, _ := json.Marshal(map[string]any{"provider": "wuzapi", "papi_url": "https://wuzapi.exemplo.com", "papi_key": "tok",
		"recipients": []string{"120363000000000000@g.us"}})
	r := httptest.NewRequest("PUT", "/api/notify", strings.NewReader(string(b)))
	w := httptest.NewRecorder()
	a.hNotifySave(w, r)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var n Notify
	a.store.View(func(d *Data) { n = *d.Notify })
	if n.Provider != providerWuzapi || n.PapiInstance != "" {
		t.Fatalf("%+v", n)
	}
	b, _ = json.Marshal(map[string]any{"provider": "outro", "papi_url": "https://x.exemplo.com", "papi_key": "tok"})
	w = httptest.NewRecorder()
	a.hNotifySave(w, httptest.NewRequest("PUT", "/api/notify", strings.NewReader(string(b))))
	if w.Code != 422 {
		t.Fatalf("gateway inválido aceito: %d", w.Code)
	}
}

// Trocar só o gateway também mandaria a chave guardada para outro lugar: exige a senha do painel.
func TestNotifyTrocarGatewayExigeSenha(t *testing.T) {
	a := appSetup(t)
	salvar := func(m map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(m)
		w := httptest.NewRecorder()
		a.hNotifySave(w, httptest.NewRequest("PUT", "/api/notify", strings.NewReader(string(b))))
		return w
	}
	if w := salvar(map[string]any{"papi_url": "https://x.exemplo.com", "papi_instance": "avisos", "papi_key": "chave-x"}); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := salvar(map[string]any{"provider": "wuzapi", "papi_url": "https://x.exemplo.com"}); w.Code != 403 {
		t.Fatalf("trocou o gateway sem a senha: %d %s", w.Code, w.Body)
	}
}
