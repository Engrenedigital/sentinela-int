package server

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Regressões das issues #5 (2FA sem senha e código reusável) e #6 (sessões e terminais
// que sobreviviam à troca de senha e ao logout). Ver docs/ISSUES-SEGURANCA.md.

const senhaSessao = "senha-correta-123"

func appSessao(t *testing.T, dir string) (*App, http.Handler) {
	t.Helper()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := NewVault(make([]byte, 32))
	a := &App{store: st, vault: v}
	st.UpdateNow(func(d *Data) {
		if d.Admin == nil {
			d.Admin = adminRapido(senhaSessao)
		}
	})
	return a, a.Handler()
}

func reqSessao(h http.Handler, method, path, sid, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Sentinela", "1")
	r.RemoteAddr = "203.0.113.40:4444"
	if sid != "" {
		r.AddCookie(&http.Cookie{Name: "sentinela_sid", Value: sid})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func codigoAgora(t *testing.T, secretB32 string) string {
	t.Helper()
	sec, err := b32.DecodeString(secretB32)
	if err != nil {
		t.Fatal(err)
	}
	return totpAt(sec, time.Now().Unix()/30)
}

// #5: cookie roubado sem a senha não consegue trocar o segredo do 2FA.
func TestSegurancaTOTPExigeSenha(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	vitima := newTOTPSecret()
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnc, d.Admin.TOTPEnabled = a.vault.Seal(vitima, "totp"), true })
	roubada := a.sess.create()

	w := reqSessao(h, "POST", "/api/totp/setup", roubada, `{}`)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "need_password") {
		t.Fatalf("setup sem senha: %d %s (esperado 403 need_password)", w.Code, w.Body)
	}
	if w = reqSessao(h, "POST", "/api/totp/setup", roubada, `{"password":"errada"}`); w.Code != 403 {
		t.Fatalf("setup com senha errada: %d", w.Code)
	}
	// mesmo que um segredo pendente exista, enable sem senha é recusado
	a.totpMu.Lock()
	a.pendingTOTP = newTOTPSecret()
	pend := a.pendingTOTP
	a.totpMu.Unlock()
	if w = reqSessao(h, "POST", "/api/totp/enable", roubada, `{"code":"`+codigoAgora(t, pend)+`"}`); w.Code != 403 {
		t.Fatalf("enable sem senha: %d %s", w.Code, w.Body)
	}
	var enc string
	a.store.View(func(d *Data) { enc = d.Admin.TOTPEnc })
	if now, _ := a.vault.Open(enc, "totp"); now != vitima {
		t.Fatal("o segredo do 2FA foi trocado sem a senha do painel")
	}

	// o dono, com a senha, consegue; as outras sessões caem e a dele continua
	dono, outra := a.sess.create(), a.sess.create()
	w = reqSessao(h, "POST", "/api/totp/setup", dono, `{"password":"`+senhaSessao+`"}`)
	if w.Code != 200 {
		t.Fatalf("setup com senha: %d %s", w.Code, w.Body)
	}
	var st struct{ Secret string }
	json.Unmarshal(w.Body.Bytes(), &st)
	code := codigoAgora(t, st.Secret)
	if w = reqSessao(h, "POST", "/api/totp/enable", dono, `{"code":"`+code+`","password":"`+senhaSessao+`"}`); w.Code != 200 {
		t.Fatalf("enable com senha: %d %s", w.Code, w.Body)
	}
	if a.sess.valid(outra) || a.sess.valid(roubada) || !a.sess.valid(dono) {
		t.Fatal("ativar o 2FA deveria derrubar as outras sessões e manter a atual")
	}
	if a.sess.elevated(dono) {
		t.Fatal("ativar o 2FA deveria derrubar as elevações")
	}
	// o código usado para ativar não serve para entrar
	if w = reqSessao(h, "POST", "/api/login", "", `{"password":"`+senhaSessao+`","code":"`+code+`"}`); w.Code != 401 {
		t.Fatalf("login com o código usado na ativação: %d (esperado 401)", w.Code)
	}
}

// #5: o mesmo código TOTP não entra duas vezes, nem depois de reiniciar o painel.
func TestSegurancaTOTPSemReuso(t *testing.T) {
	dir := t.TempDir()
	a, h := appSessao(t, dir)
	secret := newTOTPSecret()
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnc, d.Admin.TOTPEnabled = a.vault.Seal(secret, "totp"), true })
	code := codigoAgora(t, secret)
	login := func(h http.Handler) int {
		return reqSessao(h, "POST", "/api/login", "", `{"password":"`+senhaSessao+`","code":"`+code+`"}`).Code
	}
	if c := login(h); c != 200 {
		t.Fatalf("primeiro login: %d", c)
	}
	if c := login(h); c != 401 {
		t.Fatalf("mesmo código aceito duas vezes (%d)", c)
	}
	// "reinicia" o painel: o último passo aceito ficou gravado nos dados
	a.store.Flush()
	_, h2 := appSessao(t, dir)
	if c := login(h2); c != 401 {
		t.Fatalf("mesmo código aceito depois de reiniciar (%d)", c)
	}
	// trocar a senha não zera a memória do último passo
	sid := a.sess.create()
	if w := reqSessao(h, "POST", "/api/password", sid, `{"Current":"`+senhaSessao+`","New":"`+senhaSessao+`"}`); w.Code != 200 {
		t.Fatalf("troca de senha: %d %s", w.Code, w.Body)
	}
	if c := login(h); c != 401 {
		t.Fatalf("mesmo código aceito depois de trocar a senha (%d)", c)
	}
}

// #6: trocar a senha derruba as outras sessões e as elevações; a atual continua.
func TestSegurancaTrocaSenhaDerrubaSessoes(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	vitima, atacante := a.sess.create(), a.sess.create()
	a.sess.elevate(atacante)
	a.sess.elevate(vitima)
	if w := reqSessao(h, "POST", "/api/password", vitima, `{"Current":"`+senhaSessao+`","New":"senha-nova-muito-forte"}`); w.Code != 200 {
		t.Fatalf("troca de senha: %d %s", w.Code, w.Body)
	}
	if c := reqSessao(h, "GET", "/api/settings", atacante, "").Code; c != 401 {
		t.Fatalf("sessão antiga continuou valendo depois da troca de senha (%d)", c)
	}
	if c := reqSessao(h, "GET", "/api/settings", vitima, "").Code; c != 200 {
		t.Fatalf("a sessão que trocou a senha caiu (%d)", c)
	}
	if a.sess.elevated(atacante) || a.sess.elevated(vitima) {
		t.Fatal("elevação sobreviveu à troca de senha")
	}
	// desligar o 2FA também derruba as outras
	a.store.UpdateNow(func(d *Data) { d.Admin = adminRapido(senhaSessao); d.Admin.TOTPEnabled = true })
	outra := a.sess.create()
	if w := reqSessao(h, "POST", "/api/totp/disable", vitima, `{"password":"`+senhaSessao+`"}`); w.Code != 200 {
		t.Fatalf("desligar 2FA: %d %s", w.Code, w.Body)
	}
	if a.sess.valid(outra) || !a.sess.valid(vitima) {
		t.Fatal("desligar o 2FA deveria derrubar as outras sessões e manter a atual")
	}
}

// sshEco sobe um servidor SSH em loopback que responde "EXEC:<linha>" a cada linha recebida.
func sshEco(t *testing.T) (port int, hostKey string, cmds *atomic.Int32) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hs)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	cmds = &atomic.Int32{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rq, _ := nc.Accept()
					go func() {
						for r := range rq {
							r.Reply(true, nil)
						}
					}()
					go func() {
						br := bufio.NewReader(ch)
						for {
							line, err := br.ReadString('\n')
							if err != nil {
								return
							}
							cmds.Add(1)
							ch.Write([]byte("EXEC:" + line))
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, base64.StdEncoding.EncodeToString(hs.PublicKey().Marshal()), cmds
}

type wsTeste struct {
	conn net.Conn
	br   *bufio.Reader
	got  strings.Builder
}

func abrirTerminal(t *testing.T, srvURL, sid string) *wsTeste {
	t.Helper()
	return abrirTerminalModo(t, srvURL, sid, "shell")
}

func abrirTerminalModo(t *testing.T, srvURL, sid, modo string) *wsTeste {
	t.Helper()
	host := strings.TrimPrefix(srvURL, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.Write([]byte("GET /ws/terminal?server=srv1&mode=" + modo + " HTTP/1.1\r\nHost: " + host +
		"\r\nOrigin: http://" + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\nCookie: sentinela_sid=" + sid + "\r\n\r\n"))
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("upgrade falhou: %s", status)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	return &wsTeste{conn: conn, br: br}
}

func (c *wsTeste) send(txt string) {
	p := []byte(txt)
	hdr := []byte{0x81, 0x80 | byte(len(p)), 1, 2, 3, 4}
	for i := range p {
		p[i] ^= hdr[2+i%4]
	}
	c.conn.Write(append(hdr, p...))
}

// readUntil lê quadros até achar `want`; devolve false se a conexão fechar (quadro de
// fechamento ou EOF) ou o prazo acabar antes.
func (c *wsTeste) readUntil(want string, prazo time.Duration) bool {
	c.conn.SetReadDeadline(time.Now().Add(prazo))
	for !strings.Contains(c.got.String(), want) {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return false
		}
		n := int(h[1] & 0x7f)
		if n == 126 {
			var b [2]byte
			io.ReadFull(c.br, b[:])
			n = int(binary.BigEndian.Uint16(b[:]))
		}
		p := make([]byte, n)
		io.ReadFull(c.br, p)
		if h[0]&0x0f == 0x8 { // fechamento
			return false
		}
		c.got.Write(p)
	}
	return true
}

// #6: terminal aberto para de aceitar comandos quando a sessão cai (logout ou expiração).
func TestSegurancaTerminalFechaSemSessao(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	a.termRecheck = 100 * time.Millisecond
	port, hk, cmds := sshEco(t)
	s := &Server{ID: "srv1", Name: "x", Host: "127.0.0.1", Port: port, User: "root", AuthType: "password", HostKey: hk}
	s.PasswordEnc = a.vault.Seal("pw", "srv1:password")
	a.store.UpdateNow(func(d *Data) { d.Servers = append(d.Servers, s) })
	srv := httptest.NewServer(h)
	defer srv.Close()

	// logout seguido de nova tecla: o comando não chega ao servidor
	sid := a.sess.create()
	a.sess.elevate(sid)
	ws := abrirTerminal(t, srv.URL, sid)
	ws.send(`{"t":"i","d":"antes\n"}`)
	if !ws.readUntil("EXEC:antes", 5*time.Second) {
		t.Fatalf("terminal não funcionou com sessão válida: %q", ws.got.String())
	}
	if c := reqSessao(h, "POST", "/api/logout", sid, "").Code; c != 200 {
		t.Fatalf("logout: %d", c)
	}
	ws.send(`{"t":"i","d":"depois-do-logout\n"}`)
	if ws.readUntil("EXEC:depois-do-logout", 2*time.Second) {
		t.Fatal("terminal executou comando depois do logout")
	}
	if n := cmds.Load(); n != 1 {
		t.Fatalf("comandos executados no SSH: %d (esperado 1)", n)
	}

	// sessão expira com o terminal parado: a conferência periódica fecha a conexão
	sid2 := a.sess.create()
	a.sess.elevate(sid2)
	ws2 := abrirTerminal(t, srv.URL, sid2)
	ws2.send(`{"t":"i","d":"ok2\n"}`)
	if !ws2.readUntil("EXEC:ok2", 5*time.Second) {
		t.Fatalf("segundo terminal não funcionou: %q", ws2.got.String())
	}
	a.sess.mu.Lock()
	a.sess.m[sid2] = time.Now().Add(-time.Second)
	a.sess.mu.Unlock()
	if !ws2.readUntil("Sessão do painel encerrada", 3*time.Second) {
		t.Fatalf("terminal não foi fechado pela conferência periódica: %q", ws2.got.String())
	}
}

// #5: a elevação genérica da sessão (senha confirmada em reveal, env, compose...) não
// basta para trocar o 2FA: quem tem o cookie dessa sessão herdaria a elevação.
func TestSegurancaTOTPElevacaoNaoTroca2FA(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	vitima := newTOTPSecret()
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnc, d.Admin.TOTPEnabled = a.vault.Seal(vitima, "totp"), true })
	sid := a.sess.create()
	a.sess.elevate(sid)

	w := reqSessao(h, "POST", "/api/totp/setup", sid, `{}`)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "need_password") {
		t.Fatalf("setup só com a sessão elevada: %d %s (esperado 403 need_password)", w.Code, w.Body)
	}
	// segredo pendente criado por outra sessão: o enable elevado sem senha é recusado
	outra := a.sess.create()
	w = reqSessao(h, "POST", "/api/totp/setup", outra, `{"password":"`+senhaSessao+`"}`)
	if w.Code != 200 {
		t.Fatalf("setup com senha: %d %s", w.Code, w.Body)
	}
	var st struct{ Secret string }
	json.Unmarshal(w.Body.Bytes(), &st)
	if w = reqSessao(h, "POST", "/api/totp/enable", sid, `{"code":"`+codigoAgora(t, st.Secret)+`"}`); w.Code != 403 {
		t.Fatalf("enable elevado sem senha, de outra sessão: %d %s", w.Code, w.Body)
	}
	var enc string
	a.store.View(func(d *Data) { enc = d.Admin.TOTPEnc })
	if now, _ := a.vault.Open(enc, "totp"); now != vitima {
		t.Fatal("o segredo do 2FA foi trocado sem digitar a senha")
	}

	// fluxo legítimo: setup com senha e enable só com o código, na mesma sessão
	if w = reqSessao(h, "POST", "/api/totp/enable", outra, `{"code":"`+codigoAgora(t, st.Secret)+`"}`); w.Code != 200 {
		t.Fatalf("enable na sessão do setup: %d %s", w.Code, w.Body)
	}
	a.store.View(func(d *Data) { enc = d.Admin.TOTPEnc })
	if now, _ := a.vault.Open(enc, "totp"); now != st.Secret || !a.sess.valid(outra) {
		t.Fatal("fluxo legítimo de troca do 2FA não funcionou")
	}
}
