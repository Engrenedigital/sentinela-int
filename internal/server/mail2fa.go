package server

// 2FA por e-mail: alternativa ao app autenticador, sem substituí-lo.
//
//   - Só existe com o 2FA do app ligado e com um SMTP configurado pelo dono E verificado
//     (o código de verificação chega no endereço novo antes de ele valer).
//   - Trocar o SMTP ou o destinatário pede a senha do painel e o código do APP (não do e-mail).
//   - Código de 6 dígitos, uso único, vale 10 minutos, no máximo 5 tentativas (somando todos os
//     IPs); cada código serve só para o fim pedido (entrar, verificar o endereço).
//   - Envio: no máximo um a cada 60 s e 5 por hora.
//   - O código fica só na memória, como hash. Envio, uso e erro vão para o histórico.

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	mailCodeTTL      = 10 * time.Minute
	mailCodeTries    = 5
	mailSendCooldown = 60 * time.Second
	mailSendPerHour  = 5

	mailLogin  = "login"
	mailVerify = "verificar"
)

type MailConfig struct {
	Host       string     `json:"host"`
	Port       int        `json:"port"`
	TLS        string     `json:"tls"` // starttls (587) | tls (465)
	User       string     `json:"user"`
	PassEnc    string     `json:"pass_enc,omitempty"`
	From       string     `json:"from"`
	To         string     `json:"to"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
}

type mailCode struct {
	hash    string
	purpose string
	exp     time.Time
	left    int
}

type mailSender func(c MailConfig, pass, subject, body string) error

var reMailHost = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

// mailReady: e-mail configurado e verificado.
func (a *App) mailReady() (MailConfig, bool) {
	var c MailConfig
	ok := false
	a.store.View(func(d *Data) {
		if d.Mail != nil {
			c, ok = *d.Mail, d.Mail.Verified
		}
	})
	return c, ok
}

func maskEmail(s string) string {
	u, d, ok := strings.Cut(s, "@")
	if !ok || u == "" {
		return "***"
	}
	return u[:1] + "***@" + d
}

func random6() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

// sendMailCode gera e envia um código novo para o fim pedido (o anterior deixa de valer).
// Devolve código HTTP e mensagem quando não envia.
func (a *App) sendMailCode(c MailConfig, purpose, ip string) (int, string) {
	a.mailMu.Lock()
	now := time.Now()
	var recent []time.Time
	for _, t := range a.mailSent {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	a.mailSent = recent
	if len(recent) > 0 && now.Sub(recent[len(recent)-1]) < mailSendCooldown {
		a.mailMu.Unlock()
		return 429, "Aguarde 1 minuto para pedir outro código."
	}
	if len(recent) >= mailSendPerHour {
		a.mailMu.Unlock()
		return 429, "Limite de 5 códigos por hora atingido."
	}
	code := random6()
	a.mailCode = &mailCode{hash: sha256Hex(code), purpose: purpose, exp: now.Add(mailCodeTTL), left: mailCodeTries}
	a.mailSent = append(a.mailSent, now)
	a.mailMu.Unlock()

	pass, err := a.vault.Open(c.PassEnc, "smtp_pass")
	if err != nil {
		return 500, err.Error()
	}
	what := map[string]string{mailLogin: "entrar no painel", mailVerify: "confirmar este endereço"}[purpose]
	body := "Código do Sentinela: " + code + "\r\n\r\nPara " + what + ". Vale 10 minutos e uma vez só.\r\nPedido feito do IP " + ip +
		".\r\n\r\nSe não foi você, troque a senha do painel e revise as sessões abertas.\r\n"
	send := a.mailSend
	if send == nil {
		send = smtpSend
	}
	if err := send(c, pass, "Sentinela: código "+code, body); err != nil {
		a.mailMu.Lock()
		a.mailCode = nil
		a.mailMu.Unlock()
		a.mailEvent(ip, "Código do 2FA não enviado para "+maskEmail(c.To)+": "+err.Error())
		return 502, "Não foi possível enviar o e-mail: " + err.Error()
	}
	a.mailEvent(ip, "Código do 2FA enviado para "+maskEmail(c.To)+" ("+purpose+")")
	return 200, ""
}

// checkMailCode confere o código (uso único, prazo, tentativas, fim). Nunca aceita sem e-mail
// verificado, salvo o próprio código de verificação.
func (a *App) checkMailCode(code, purpose, ip string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	if _, ready := a.mailReady(); !ready && purpose != mailVerify {
		return false
	}
	a.mailMu.Lock()
	c := a.mailCode
	ok, why := false, ""
	switch {
	case c == nil:
		why = "nenhum código ativo"
	case time.Now().After(c.exp):
		a.mailCode, why = nil, "código vencido"
	case c.purpose != purpose:
		why = "código pedido para outro fim"
	case subtle.ConstantTimeCompare([]byte(c.hash), []byte(sha256Hex(code))) == 1:
		a.mailCode, ok = nil, true
	default:
		c.left--
		why = "código errado"
		if c.left <= 0 {
			a.mailCode, why = nil, "código errado; tentativas esgotadas"
		}
	}
	a.mailMu.Unlock()
	if c == nil {
		return false // sem código ativo não há o que registrar
	}
	if ok {
		a.mailEvent(ip, "Código do 2FA por e-mail aceito ("+purpose+")")
	} else {
		a.mailEvent(ip, "Código do 2FA por e-mail recusado ("+purpose+"): "+why)
	}
	return ok
}

func (a *App) mailEvent(ip, detail string) {
	a.store.Update(func(d *Data) { d.addEvent(Event{Kind: "admin", IP: ip, Detail: detail}) })
}

// requireAppTOTP confere o código do app autenticador (com limite de tentativas; cada código vale
// uma vez). O do e-mail não serve aqui: quem invadiu a caixa não pode trocar o próprio destino.
func (a *App) requireAppTOTP(w http.ResponseWriter, r *http.Request, code, why string) bool {
	var enc string
	var on bool
	a.store.View(func(d *Data) {
		if d.Admin != nil {
			enc, on = d.Admin.TOTPEnc, d.Admin.TOTPEnabled
		}
	})
	if !on {
		writeErr(w, 403, "Ligue antes o 2FA do app. "+why)
		return false
	}
	secret, err := a.vault.Open(enc, "totp")
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	res := a.attempt(a.clientIP(r), func() bool {
		st, ok := totpMatch(secret, strings.TrimSpace(code))
		return ok && a.claimTOTPStep(st)
	})
	if writeLimited(w, res) {
		return false
	}
	if res != pwOK {
		writeErr(w, 403, "Código do app incorreto ou já usado. "+why)
		return false
	}
	return true
}

// smtpSend envia por SMTP com TLS obrigatório (STARTTLS ou TLS direto).
func smtpSend(c MailConfig, pass, subject, body string) error {
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	d := &net.Dialer{Timeout: 15 * time.Second}
	tc := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if c.TLS == "tls" {
		conn, err = tls.DialWithDialer(d, "tcp", addr, tc)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(45 * time.Second))
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.TLS != "tls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("o servidor SMTP não oferece STARTTLS")
		}
		if err := cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if c.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.User, pass, c.Host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return err
	}
	if err := cl.Rcpt(c.To); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	msg := "From: " + c.From + "\r\nTo: " + c.To + "\r\nSubject: " + mime.QEncoding.Encode("utf-8", subject) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMessage-ID: <" + randHex(12) + "@sentinela>\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// ---------- Rotas ----------

// hMailGet: GET /api/mail → configuração sem a senha.
func (a *App) hMailGet(w http.ResponseWriter, r *http.Request) {
	var c MailConfig
	a.store.View(func(d *Data) {
		if d.Mail != nil {
			c = *d.Mail
		}
	})
	has := c.PassEnc != ""
	c.PassEnc = ""
	writeJSON(w, 200, map[string]any{"config": c, "has_pass": has})
}

// hMailSave: PUT /api/mail {host, port, tls, user, pass, from, to, password, totp}. Pede a senha e o
// código do APP; o endereço só passa a valer depois do código de verificação. Host vazio desliga.
func (a *App) hMailSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host, TLS, User, Pass, From, To, Password, TOTP string
		Port                                            int
	}
	if !readJSON(w, r, &in, 1<<14) {
		return
	}
	in.Host, in.From, in.To, in.User = strings.TrimSpace(in.Host), strings.TrimSpace(in.From), strings.TrimSpace(in.To), strings.TrimSpace(in.User)
	if in.Host != "" {
		if !reMailHost.MatchString(in.Host) || in.Port < 1 || in.Port > 65535 || (in.TLS != "starttls" && in.TLS != "tls") {
			writeErr(w, 422, "Servidor SMTP, porta ou tipo de TLS inválido.")
			return
		}
		for _, e := range []string{in.From, in.To} {
			if ad, err := mail.ParseAddress(e); err != nil || ad.Address != e {
				writeErr(w, 422, "Endereço de e-mail inválido: "+e)
				return
			}
		}
		if strings.ContainsAny(in.User+in.Pass, "\r\n") {
			writeErr(w, 422, "Usuário ou senha do SMTP inválidos.")
			return
		}
	}
	if !a.confirmAdmin(w, r, in.Password) || !a.requireAppTOTP(w, r, in.TOTP, "Mudar o e-mail do 2FA exige o código do app autenticador.") {
		return
	}
	ip := a.clientIP(r)
	if in.Host == "" {
		a.store.UpdateNow(func(d *Data) { d.Mail = nil })
		a.mailMu.Lock()
		a.mailCode = nil
		a.mailMu.Unlock()
		a.mailEvent(ip, "2FA por e-mail desligado")
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	var cfg MailConfig
	a.store.UpdateNow(func(d *Data) {
		old := ""
		if d.Mail != nil {
			old = d.Mail.PassEnc
		}
		enc := old
		if in.Pass != "" {
			enc = a.vault.Seal(in.Pass, "smtp_pass")
		}
		d.Mail = &MailConfig{Host: in.Host, Port: in.Port, TLS: in.TLS, User: in.User, PassEnc: enc, From: in.From, To: in.To}
		cfg = *d.Mail
	})
	a.mailEvent(ip, "E-mail do 2FA configurado: "+in.Host+":"+strconv.Itoa(in.Port)+" para "+maskEmail(in.To)+" (aguardando verificação)")
	a.notify("panel_login", "✉️ E-mail do 2FA do painel alterado para "+maskEmail(in.To)+" (a partir de "+ip+")")
	if code, msg := a.sendMailCode(cfg, mailVerify, ip); code != 200 {
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sent_to": maskEmail(in.To)})
}

// hMailVerify: POST /api/mail/verify {code} → o endereço passa a valer.
func (a *App) hMailVerify(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	if !readJSON(w, r, &in, 1<<10) {
		return
	}
	ip := a.clientIP(r)
	res := a.attempt(ip, func() bool { return a.checkMailCode(in.Code, mailVerify, ip) })
	if writeLimited(w, res) {
		return
	}
	if res != pwOK {
		writeErr(w, 403, "Código incorreto, vencido ou já usado.")
		return
	}
	a.store.UpdateNow(func(d *Data) {
		if d.Mail != nil {
			t := time.Now().UTC()
			d.Mail.Verified, d.Mail.VerifiedAt = true, &t
		}
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// hLoginMailCode: POST /api/login/email-code {password} → envia o código de login.
// Só com a senha certa (passa pelo limitador do login); a resposta não diz se há e-mail.
func (a *App) hLoginMailCode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password string }
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	ip := a.clientIP(r)
	res := a.attempt(ip, func() bool { return a.checkAdminPasswordSafe(in.Password) })
	if writeLimited(w, res) {
		return
	}
	if res != pwOK {
		a.store.Update(func(d *Data) { d.addLoginFail(ip) })
		writeErr(w, 401, "Senha incorreta.")
		return
	}
	c, ok := a.mailReady()
	if !ok {
		writeErr(w, 422, "O código por e-mail não está configurado. Use o app autenticador.")
		return
	}
	if code, msg := a.sendMailCode(c, mailLogin, ip); code != 200 {
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sent_to": maskEmail(c.To)})
}

func (a *App) checkAdminPasswordSafe(pw string) bool {
	var adm Admin
	a.store.View(func(d *Data) {
		if d.Admin != nil {
			adm = *d.Admin
		}
	})
	return pw != "" && adm.Hash != "" && adm.check(pw)
}
