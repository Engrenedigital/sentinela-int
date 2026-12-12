package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func appSetup(t *testing.T) *App {
	t.Helper()
	a, err := New(Config{DataDir: t.TempDir(), MasterKey: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func setupDe(h http.Handler, code, ip string) int {
	b, _ := json.Marshal(map[string]string{"Password": "senha-muito-forte-123", "Code": code})
	r := httptest.NewRequest("POST", "/api/setup", bytes.NewReader(b))
	r.Header.Set("X-Sentinela", "1")
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// #9: código de configuração com limite de tentativas e tamanho que não se adivinha.
func TestSegurancaSetupCodeLimitado(t *testing.T) {
	a := appSetup(t)
	h := a.Handler()
	a.setupMu.Lock()
	code := a.setupCode
	a.setupMu.Unlock()
	if len(code) < 24 {
		t.Fatalf("código curto demais: %d hex", len(code))
	}
	c := map[int]int{}
	for i := 0; i < 50; i++ {
		c[setupDe(h, "deadbeef", "203.0.113.9")]++
	}
	if c[403] != 5 || c[429] != 45 {
		t.Fatalf("50 códigos errados do mesmo IP: %v", c)
	}
	if got := setupDe(h, code, "203.0.113.9"); got != 429 {
		t.Fatalf("código certo de IP bloqueado deu %d", got)
	}
	if got := setupDe(h, code, "198.51.100.3"); got != 200 {
		t.Fatalf("código certo de outro IP deu %d", got)
	}
	if got := setupDe(h, code, "198.51.100.3"); got != 403 {
		t.Fatalf("código reaproveitado depois da configuração deu %d", got)
	}
}

// #9: leitura e escrita do setupCode sincronizadas (o -race acusa se não estiverem).
func TestSegurancaSetupCodeSemCorrida(t *testing.T) {
	a := appSetup(t)
	h := a.Handler()
	a.setupMu.Lock()
	code := a.setupCode
	a.setupMu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i == 0 {
				setupDe(h, code, "198.51.100.1")
				return
			}
			for j := 0; j < 20; j++ {
				setupDe(h, "00000000", "198.51.100.2")
			}
		}(i)
	}
	wg.Wait()
	ok := false
	a.store.View(func(d *Data) { ok = d.Admin != nil })
	if !ok {
		t.Fatal("configuração com o código certo não aconteceu")
	}
}
