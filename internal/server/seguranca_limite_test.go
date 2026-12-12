package server

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// adminRapido cria o administrador com poucas iterações de PBKDF2: os testes rodam com -race.
func adminRapido(pw string) *Admin {
	salt := []byte("sal-de-teste-123")
	key, _ := pbkdf2.Key(sha256.New, pw, salt, 1000, 32)
	return &Admin{Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(key), Iter: 1000}
}

func appLimite(t *testing.T) *App {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v, _ := NewVault(make([]byte, 32))
	a := &App{store: st, vault: v}
	st.Update(func(d *Data) { d.Admin = adminRapido("senha-correta-123") })
	return a
}

func loginDe(a *App, pw, ip string) int {
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(fmt.Sprintf(`{"Password":%q}`, pw)))
	r.Header.Set("X-Sentinela", "1")
	r.RemoteAddr = ip
	w := httptest.NewRecorder()
	csrf(a.hLogin)(w, r)
	return w.Code
}

// rajada dispara n chamadas simultâneas e conta os códigos de resposta.
func rajada(n int, f func(i int) int) map[int]int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	start := make(chan struct{})
	c := map[int]int{}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			code := f(i)
			mu.Lock()
			c[code]++
			mu.Unlock()
		}(i)
	}
	close(start)
	wg.Wait()
	return c
}

// #1: rajada simultânea do mesmo IP não pode conferir mais que 5 senhas.
func TestSegurancaLoginRajadaLimitada(t *testing.T) {
	a := appLimite(t)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	const n = 200
	c := rajada(n, func(i int) int {
		pw := fmt.Sprintf("errada-%d", i)
		if i == n-1 {
			pw = "senha-correta-123"
		}
		return loginDe(a, pw, "203.0.113.7:4444")
	})
	if c[401]+c[200] > 5 {
		t.Fatalf("rajada conferiu %d senhas (limite 5): %v", c[401]+c[200], c)
	}
	if c[429] < n-5 {
		t.Fatalf("esperado ao menos %d respostas 429: %v", n-5, c)
	}
	log.SetOutput(os.Stderr)
	// #1: o aviso de bloqueio sai uma vez só, na transição para bloqueado.
	if k := strings.Count(buf.String(), "ALERTA [panel_block]"); c[401] >= 5 && k != 1 {
		t.Fatalf("aviso panel_block saiu %d vezes", k)
	}
	// #2: falhas do mesmo IP agregadas em um evento, fora da cota de auditoria.
	var fails []Event
	a.store.View(func(d *Data) {
		for _, e := range d.Events {
			if strings.Contains(e.Detail, "recusada") {
				fails = append(fails, e)
			}
		}
	})
	if c[401] > 0 && (len(fails) != 1 || fails[0].Kind != "panel_fail" || fails[0].Count != c[401]) {
		t.Fatalf("falhas não agregadas: %d recusas -> %+v", c[401], fails)
	}
}

func TestSegurancaLoginSerialBloqueia(t *testing.T) {
	a := appLimite(t)
	c := map[int]int{}
	for i := 0; i < 20; i++ {
		c[loginDe(a, fmt.Sprintf("errada-%d", i), "203.0.113.7:1")]++
	}
	if c[401] != 5 || c[429] != 15 {
		t.Fatalf("em série: esperado 5x401 e 15x429, veio %v", c)
	}
	if code := loginDe(a, "senha-correta-123", "203.0.113.7:1"); code != 429 {
		t.Fatalf("senha certa com IP bloqueado deu %d", code)
	}
	// outro IP segue entrando; senha certa não consome tentativa
	for i := 0; i < 8; i++ {
		if code := loginDe(a, "senha-correta-123", "198.51.100.9:1"); code != 200 {
			t.Fatalf("login certo %d deu %d", i, code)
		}
	}
}

// #1: confirmAdmin (reveal, harden) com a mesma reserva atômica.
func TestSegurancaConfirmAdminRajadaLimitada(t *testing.T) {
	a := appLimite(t)
	c := rajada(200, func(i int) int {
		r := httptest.NewRequest("POST", "/x", nil)
		r.RemoteAddr = "203.0.113.8:1"
		w := httptest.NewRecorder()
		a.confirmAdmin(w, r, fmt.Sprintf("errada-%d", i))
		return w.Code
	})
	if c[403] > 5 || c[429] < 195 {
		t.Fatalf("confirmAdmin em rajada: %v", c)
	}
}

// #7: trocar a senha e desligar o 2FA passam pelo limitador.
func TestSegurancaSenhaETOTPComLimite(t *testing.T) {
	a := appLimite(t)
	a.store.Update(func(d *Data) { d.Admin.TOTPEnabled = true; d.Admin.TOTPEnc = "x" })
	dis := func(p, ip string) int {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"Password":"`+p+`"}`))
		r.RemoteAddr = ip
		w := httptest.NewRecorder()
		a.hTOTPDisable(w, r)
		return w.Code
	}
	pw := func(cur, ip string) int {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"Current":"`+cur+`","New":"nova-senha-xyz-1"}`))
		r.RemoteAddr = ip
		w := httptest.NewRecorder()
		a.hPassword(w, r)
		return w.Code
	}
	for name, f := range map[string]func(string, string) int{"hTOTPDisable": dis, "hPassword": pw} {
		ip := "203.0.113.20:1"
		if name == "hPassword" {
			ip = "203.0.113.21:1"
		}
		c := map[int]int{}
		for i := 0; i < 30; i++ {
			c[f("errada", ip)]++
		}
		if c[403] != 5 || c[429] != 25 {
			t.Fatalf("%s: 30 erros -> %v (esperado 5x403, 25x429)", name, c)
		}
		if code := f("senha-correta-123", ip); code != 429 {
			t.Fatalf("%s: senha certa com IP bloqueado deu %d", name, code)
		}
	}
}

// #11: endereços diferentes do mesmo /64 contam juntos.
func TestSegurancaLimiteIPv6Por64(t *testing.T) {
	a := appLimite(t)
	c := map[int]int{}
	for i := 0; i < 10; i++ {
		c[loginDe(a, "errada", fmt.Sprintf("[2001:db8:1:2::%x]:443", i+1))]++
	}
	if c[401] != 5 || c[429] != 5 {
		t.Fatalf("mesmo /64: %v", c)
	}
	if code := loginDe(a, "senha-correta-123", "[2001:db8:1:3::1]:443"); code != 200 {
		t.Fatalf("outro /64 não devia estar bloqueado: %d", code)
	}
	if limKey("::ffff:203.0.113.5") != "203.0.113.5" {
		t.Fatalf("IPv4 mapeado: %s", limKey("::ffff:203.0.113.5"))
	}
}

// #2: eventos de origem externa não expulsam os de auditoria.
func TestSegurancaAuditoriaComCotaPropria(t *testing.T) {
	var d Data
	d.addEvent(Event{Kind: "admin", Detail: "Login no painel"})
	d.addEvent(Event{Kind: "reveal", Detail: "Credenciais exibidas no painel"})
	for i := 0; i < maxEvents*2; i++ {
		d.addEvent(Event{Kind: "ssh_login", IP: fmt.Sprint(i)})
		d.addLoginFail(fmt.Sprintf("198.51.%d.%d", i/250, i%250))
	}
	if len(d.Events) > maxEvents+maxEvents/20 {
		t.Fatalf("total %d", len(d.Events))
	}
	kinds := map[string]int{}
	for i, e := range d.Events {
		kinds[e.Kind]++
		if i > 0 && e.ID <= d.Events[i-1].ID {
			t.Fatal("ordem dos eventos perdida")
		}
	}
	if kinds["admin"] != 1 || kinds["reveal"] != 1 {
		t.Fatalf("auditoria expulsa por eventos externos: %v", kinds)
	}
	// e a auditoria, sozinha, também tem teto: sobra espaço para os externos
	for i := 0; i < maxEvents; i++ {
		d.addEvent(Event{Kind: "admin"})
	}
	kinds = map[string]int{}
	for _, e := range d.Events {
		kinds[e.Kind]++
	}
	if len(d.Events) > maxEvents+maxEvents/20 || kinds["admin"]+kinds["reveal"] > maxEvents || kinds["ssh_login"]+kinds["panel_fail"] < maxEvents-maxAuditEvents {
		t.Fatalf("cotas: %v", kinds)
	}
}
