package server

// API de atualizações para agentes (chaves snt_) e auditoria só de acréscimo.
//
// Regras (todas no painel, não no cliente):
//   - A chave é criada só pela tela, com a senha do painel e o código do 2FA; o painel guarda só
//     o hash SHA-256 e mostra o segredo uma vez.
//   - Cada chave tem escopos (updates:read, updates:apply), lista de servidores, IPs de origem
//     permitidos (IP ou CIDR, obrigatório) e validade (1 a 30 dias, ou sem prazo). Pode ser revogada.
//   - Ela só vale nas rotas /api/v1/…: nunca em terminal, credenciais, env, SSH etc.
//   - Aplicar só pacotes de uma prévia recente (preview_id, até 2 h) do mesmo servidor.
//   - Servidor de produção (o padrão) exige o código do 2FA em toda aplicação, pela chave ou pela
//     tela. Só o dono (senha + 2FA) marca um servidor como teste/CI (updates_no_totp).
//   - Reiniciar o servidor não existe na API.
//   - Toda chamada (aceita ou negada) vira uma linha em audit.jsonl, aberto só com O_APPEND;
//     cada linha leva o hash da anterior: apagar ou editar uma linha quebra a cadeia.

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	scopeRead  = "updates:read"
	scopeApply = "updates:apply"

	apiKeyPrefix     = "snt_"
	apiKeyMaxDays    = 30
	maxAPIKeys       = 50
	previewMaxAge    = 2 * time.Hour
	auditFile        = "audit.jsonl"
	auditReadMaxLine = 1 << 20
)

type APIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Hash       string     `json:"hash"` // sha256 do segredo inteiro (snt_…)
	Hint       string     `json:"hint"` // últimos 4 caracteres, para reconhecer
	Scopes     []string   `json:"scopes"`
	Servers    []string   `json:"servers"`
	IPs        []string   `json:"ips"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"` // nil = sem prazo (vale até revogar)
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	LastIP     string     `json:"last_ip,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func (k *APIKey) hasScope(s string) bool { return slices.Contains(k.Scopes, s) }
func (k *APIKey) active(now time.Time) bool {
	return k.RevokedAt == nil && (k.ExpiresAt == nil || now.Before(*k.ExpiresAt))
}
func (k *APIKey) allows(id string) bool { return slices.Contains(k.Servers, id) }

func ipAllowed(list []string, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(addr) {
			return true
		}
		if a, err := netip.ParseAddr(s); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// ---------- Auditoria ----------

type AuditEntry struct {
	Time     time.Time `json:"t"`
	Action   string    `json:"acao"`           // chave_criada, chave_revogada, politica, listar, previa, aplicar, status, negado…
	Actor    string    `json:"quem"`           // "painel" ou "chave:<id>"
	IP       string    `json:"ip,omitempty"`   // origem da requisição
	Route    string    `json:"rota,omitempty"` // método + caminho
	Server   string    `json:"servidor,omitempty"`
	Packages []string  `json:"pacotes,omitempty"`
	Reason   string    `json:"motivo,omitempty"` // dado pelo agente ou razão da negação
	Result   string    `json:"resultado"`        // ok | erro: … | negado
	Prev     string    `json:"prev"`
	Hash     string    `json:"hash,omitempty"`
}

func (e AuditEntry) digest() string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	return sha256Hex(string(b))
}

func (a *App) auditPath() string { return filepath.Join(filepath.Dir(a.store.path), auditFile) }

// auditWrite acrescenta uma linha. Nunca reescreve o arquivo: abre com O_APPEND a cada linha.
func (a *App) auditWrite(e AuditEntry) {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	if a.auditPrev == "" {
		a.auditPrev = "inicio"
		if list, err := readAudit(a.auditPath()); err == nil && len(list) > 0 {
			a.auditPrev = list[len(list)-1].Hash
		}
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Prev = a.auditPrev
	e.Hash = e.digest()
	line, _ := json.Marshal(e)
	f, err := os.OpenFile(a.auditPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("auditoria: %v", err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		log.Printf("auditoria: %v", err)
		return
	}
	f.Sync()
	a.auditPrev = e.Hash
}

func readAudit(path string) ([]AuditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), auditReadMaxLine)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return out, errors.New("linha ilegível na auditoria")
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// verifyAudit confere a cadeia: devolve o índice da primeira linha adulterada (-1 se íntegra).
func verifyAudit(list []AuditEntry) int {
	prev := "inicio"
	for i, e := range list {
		if e.Prev != prev || e.digest() != e.Hash {
			return i
		}
		prev = e.Hash
	}
	return -1
}

func errResult(e *updErr) string {
	if e == nil {
		return "ok"
	}
	return "erro: " + e.msg
}

func auditTail(path string, n int) ([]AuditEntry, bool) {
	list, _ := readAudit(path)
	ok := verifyAudit(list) == -1
	if n > 0 && len(list) > n {
		list = list[len(list)-n:]
	}
	if list == nil {
		list = []AuditEntry{}
	}
	return list, ok
}

// ---------- 2FA para aplicar em produção ----------

// confirmUpdateTOTP: servidor de produção (todo servidor, salvo os marcados como teste/CI)
// só recebe atualização com o código do 2FA, que vale uma vez.
func (a *App) confirmUpdateTOTP(w http.ResponseWriter, r *http.Request, s Server, code string) bool {
	if s.UpdatesNoTOTP {
		return true
	}
	return a.requireTOTP(w, r, code, "Servidor de produção: aplicar atualização exige o código do 2FA.")
}

// requireTOTP confere o código do 2FA (com limite de tentativas; cada código vale uma vez).
func (a *App) requireTOTP(w http.ResponseWriter, r *http.Request, code, why string) bool {
	var enc string
	var on bool
	a.store.View(func(d *Data) {
		if d.Admin != nil {
			enc, on = d.Admin.TOTPEnc, d.Admin.TOTPEnabled
		}
	})
	if !on {
		writeJSON(w, 403, map[string]any{"error": "Ligue o 2FA do painel (Configurações). " + why, "need_totp_setup": true})
		return false
	}
	code = strings.TrimSpace(code)
	if code == "" {
		writeJSON(w, 403, map[string]any{"error": why, "need_totp": true})
		return false
	}
	secret, err := a.vault.Open(enc, "totp")
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	res := a.attempt(a.clientIP(r), func() bool {
		st, ok := totpMatch(secret, code)
		return ok && a.claimTOTPStep(st)
	})
	if writeLimited(w, res) {
		return false
	}
	if res != pwOK {
		writeJSON(w, 403, map[string]any{"error": "Código do 2FA incorreto ou já usado.", "need_totp": true})
		return false
	}
	return true
}

// ---------- Prévias guardadas ----------

type cachedPreview struct {
	ID   string
	At   time.Time
	Pkgs map[string]bool
	Sum  map[string]int
	All  bool // false = só pacotes de segurança: o total não é o de pendentes
}

func (a *App) rememberPreview(serverID string, u updPreview, all bool) string {
	c := cachedPreview{All: all, ID: randHex(8), At: time.Now(), Pkgs: map[string]bool{}, Sum: map[string]int{}}
	for _, p := range u.Packages {
		c.Pkgs[p.Name] = true
		c.Sum["total"]++
		if p.Security {
			c.Sum["security"]++
		}
	}
	a.previews.Store(serverID, c)
	return c.ID
}

func (a *App) lastPreview(serverID string) (cachedPreview, bool) {
	v, ok := a.previews.Load(serverID)
	if !ok {
		return cachedPreview{}, false
	}
	return v.(cachedPreview), true
}

// ---------- Autenticação por chave ----------

type keyHandler func(w http.ResponseWriter, r *http.Request, k APIKey)

// keyAuthed aceita só "Authorization: Bearer snt_…" (cookie de sessão não vale aqui).
func (a *App) keyAuthed(scope string, h keyHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := a.clientIP(r)
		route := r.Method + " " + r.URL.Path
		deny := func(code int, k *APIKey, why string) {
			actor := "desconhecido"
			if k != nil {
				actor = "chave:" + k.ID
			}
			a.auditWrite(AuditEntry{Action: "negado", Actor: actor, IP: ip, Route: route, Server: r.PathValue("id"), Reason: why, Result: "negado"})
			writeErr(w, code, why)
		}
		raw, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		raw = strings.TrimSpace(raw)
		if !a.lim.try(ip) {
			writeErr(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
			return
		}
		if !strings.HasPrefix(raw, apiKeyPrefix) || len(raw) != len(apiKeyPrefix)+48 {
			deny(401, nil, "chave de API ausente ou inválida")
			return
		}
		hash := sha256Hex(raw)
		var k APIKey
		found := false
		a.store.View(func(d *Data) {
			for _, x := range d.APIKeys {
				if subtle.ConstantTimeCompare([]byte(x.Hash), []byte(hash)) == 1 {
					k, found = *x, true
				}
			}
		})
		if !found {
			deny(401, nil, "chave de API ausente ou inválida")
			return
		}
		a.lim.forgive(ip) // chave existente: não é adivinhação
		now := time.Now()
		switch {
		case k.RevokedAt != nil:
			deny(401, &k, "chave revogada")
			return
		case k.ExpiresAt != nil && !now.Before(*k.ExpiresAt):
			deny(401, &k, "chave vencida")
			return
		case !ipAllowed(k.IPs, ip):
			deny(403, &k, "IP "+ip+" não permitido para esta chave")
			return
		case !k.hasScope(scope):
			deny(403, &k, "a chave não tem o escopo "+scope)
			return
		}
		if id := r.PathValue("id"); id != "" && !k.allows(id) {
			deny(403, &k, "a chave não vale para este servidor")
			return
		}
		a.store.Update(func(d *Data) {
			for _, x := range d.APIKeys {
				if x.ID == k.ID {
					t := now.UTC()
					x.LastUsedAt, x.LastIP = &t, ip
				}
			}
		})
		h(w, r, k)
	}
}

// ---------- Rotas /api/v1 ----------

func (a *App) hV1List(w http.ResponseWriter, r *http.Request, k APIKey) {
	type item struct {
		ID         string          `json:"id"`
		Name       string          `json:"name"`
		Host       string          `json:"host"`
		Production bool            `json:"production"` // aplicar exige o código do 2FA
		Agent      any             `json:"agent_report,omitempty"`
		Preview    *map[string]any `json:"last_preview"`
		Note       string          `json:"note,omitempty"`
	}
	out := []item{}
	a.store.View(func(d *Data) {
		for _, s := range d.Servers {
			if !k.allows(s.ID) {
				continue
			}
			it := item{ID: s.ID, Name: s.Name, Host: s.Host, Production: !s.UpdatesNoTOTP}
			if s.Report != nil {
				it.Agent = map[string]any{"updates": s.Report.Updates, "os": s.Report.Host.OS, "kernel": s.Report.Host.Kernel,
					"uptime_sec": s.Report.Host.UptimeSec, "collected_at": s.Report.CollectedAt}
			}
			if c, ok := a.lastPreview(s.ID); ok {
				m := map[string]any{"preview_id": c.ID, "at": c.At.UTC(), "all": c.All, "security": c.Sum["security"]}
				it.Preview = &m
				if c.All {
					m["total"] = c.Sum["total"]
				} else {
					it.Note = "A última prévia só olhou segurança; o total de pendentes não foi medido. Rode a prévia com todos os pacotes."
				}
			} else {
				it.Note = "Pendências não medidas: nenhuma prévia desde que o painel iniciou. Isto não quer dizer que está em dia. Rode a prévia."
			}
			out = append(out, it)
		}
	})
	a.auditWrite(AuditEntry{Action: "listar", Actor: "chave:" + k.ID, IP: a.clientIP(r), Route: "GET /api/v1/updates", Result: "ok"})
	writeJSON(w, 200, map[string]any{"servers": out})
}

func (a *App) hV1Preview(w http.ResponseWriter, r *http.Request, k APIKey) {
	var in struct {
		All bool `json:"all"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	u, id, e := a.updRunPreview(s, in.All)
	a.auditWrite(AuditEntry{Action: "previa", Actor: "chave:" + k.ID, IP: a.clientIP(r), Route: r.Method + " " + r.URL.Path, Server: s.ID,
		Reason: "all=" + strconv.FormatBool(in.All), Result: errResult(e)})
	if e != nil {
		e.write(w)
		return
	}
	writeJSON(w, 200, map[string]any{"preview_id": id, "production": !s.UpdatesNoTOTP, "preview": u})
}

func (a *App) hV1Apply(w http.ResponseWriter, r *http.Request, k APIKey) {
	var in struct {
		PreviewID string   `json:"preview_id"`
		Packages  []string `json:"packages"`
		Reason    string   `json:"reason"`
		TOTP      string   `json:"totp"`
	}
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	ip, actor, route := a.clientIP(r), "chave:"+k.ID, r.Method+" "+r.URL.Path
	reason := strings.TrimSpace(in.Reason)
	if len(reason) > 300 {
		reason = reason[:300]
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	fail := func(code int, msg string) {
		a.auditWrite(AuditEntry{Action: "aplicar", Actor: actor, IP: ip, Route: route, Server: s.ID, Packages: in.Packages, Reason: reason, Result: "negado: " + msg})
		writeErr(w, code, msg)
	}
	list, msg := validPkgs(in.Packages)
	if msg != "" {
		fail(422, msg)
		return
	}
	if reason == "" {
		fail(422, "Informe o motivo (reason): fica na auditoria.")
		return
	}
	c, ok := a.lastPreview(s.ID)
	if !ok || in.PreviewID == "" || subtle.ConstantTimeCompare([]byte(c.ID), []byte(in.PreviewID)) != 1 {
		fail(409, "preview_id não é a prévia mais recente deste servidor: rode a prévia de novo.")
		return
	}
	if time.Since(c.At) > previewMaxAge {
		fail(409, "A prévia tem mais de 2 horas: rode de novo.")
		return
	}
	for _, p := range list {
		if !c.Pkgs[p] {
			fail(422, "O pacote "+p+" não está na prévia.")
			return
		}
	}
	if !a.confirmUpdateTOTP(w, r, s, in.TOTP) {
		a.auditWrite(AuditEntry{Action: "aplicar", Actor: actor, IP: ip, Route: route, Server: s.ID, Packages: list, Reason: reason, Result: "negado: 2FA"})
		return
	}
	e := a.updStart(s, list, actor+" ("+k.Name+")", ip)
	a.auditWrite(AuditEntry{Action: "aplicar", Actor: actor, IP: ip, Route: route, Server: s.ID, Packages: list, Reason: reason, Result: errResult(e)})
	if e != nil {
		e.write(w)
		return
	}
	writeJSON(w, 202, map[string]any{"ok": true, "count": len(list), "status": "/api/v1/servers/" + s.ID + "/updates/status"})
}

func (a *App) hV1Status(w http.ResponseWriter, r *http.Request, k APIKey) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	st, e := a.updReadStatus(s)
	res := errResult(e)
	if e == nil {
		res = "ok: active=" + st["active"].(string)
		if rc, ok := st["rc"].(int); ok {
			res += " rc=" + strconv.Itoa(rc)
		}
		if st["reboot"] == true {
			res += " reboot"
		}
	}
	a.auditWrite(AuditEntry{Action: "status", Actor: "chave:" + k.ID, IP: a.clientIP(r), Route: r.Method + " " + r.URL.Path, Server: s.ID, Result: res})
	if e != nil {
		e.write(w)
		return
	}
	writeJSON(w, 200, st)
}

func (a *App) hV1Audit(w http.ResponseWriter, r *http.Request, k APIKey) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 || n > 1000 {
		n = 100
	}
	list, ok := auditTail(a.auditPath(), 0)
	// só as chamadas desta chave: a auditoria inteira (outros servidores, IPs, chaves) fica na tela
	list = slices.DeleteFunc(list, func(e AuditEntry) bool { return e.Actor != "chave:"+k.ID })
	if len(list) > n {
		list = list[len(list)-n:]
	}
	writeJSON(w, 200, map[string]any{"entries": list, "chain_ok": ok})
}

// ---------- Gerência pela tela ----------

type apiKeyView struct {
	APIKey
	Hash   string `json:"hash,omitempty"`
	Active bool   `json:"active"`
}

func (a *App) hAPIKeys(w http.ResponseWriter, r *http.Request) {
	out := []apiKeyView{}
	now := time.Now()
	a.store.View(func(d *Data) {
		for _, k := range d.APIKeys {
			out = append(out, apiKeyView{APIKey: *k, Active: k.active(now)})
		}
	})
	writeJSON(w, 200, out)
}

// hAPIKeyCreate: POST /api/apikeys {name, scopes, servers, ips, days | no_expiry, password, totp}.
// Sem prazo: vale até ser revogada; as outras travas continuam.
func (a *App) hAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string   `json:"name"`
		Scopes   []string `json:"scopes"`
		Servers  []string `json:"servers"`
		IPs      []string `json:"ips"`
		Days     int      `json:"days"`
		NoExpiry bool     `json:"no_expiry"`
		Password string   `json:"password"`
		TOTP     string   `json:"totp"`
	}
	if !readJSON(w, r, &in, 1<<14) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 60 {
		writeErr(w, 422, "Dê um nome à chave (até 60 caracteres).")
		return
	}
	if !in.NoExpiry && (in.Days < 1 || in.Days > apiKeyMaxDays) {
		writeErr(w, 422, "Validade de 1 a 30 dias, ou sem prazo.")
		return
	}
	var scopes []string
	for _, s := range in.Scopes {
		if s != scopeRead && s != scopeApply {
			writeErr(w, 422, "Escopo desconhecido: "+s)
			return
		}
		if !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		writeErr(w, 422, "Escolha ao menos um escopo.")
		return
	}
	if slices.Contains(scopes, scopeApply) && !slices.Contains(scopes, scopeRead) {
		scopes = append(scopes, scopeRead) // aplicar sem poder ver a prévia não faz sentido
	}
	var ips []string
	for _, s := range in.IPs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Bits() < 16 && p.Addr().Is4() || p.Bits() < 48 && p.Addr().Is6() {
				writeErr(w, 422, "Faixa de IP larga demais: "+s)
				return
			}
			ips = append(ips, p.Masked().String())
			continue
		}
		if ad, err := netip.ParseAddr(s); err == nil {
			ips = append(ips, ad.Unmap().String())
			continue
		}
		writeErr(w, 422, "IP inválido: "+s)
		return
	}
	if len(ips) == 0 {
		writeErr(w, 422, "Informe de quais IPs a chave pode ser usada.")
		return
	}
	var servers []string
	for _, id := range in.Servers {
		if _, ok := a.getServer(id); !ok {
			writeErr(w, 422, "Servidor não encontrado: "+id)
			return
		}
		if !slices.Contains(servers, id) {
			servers = append(servers, id)
		}
	}
	if len(servers) == 0 {
		writeErr(w, 422, "Escolha ao menos um servidor.")
		return
	}
	if !a.confirmAdmin(w, r, in.Password) || !a.requireTOTP(w, r, in.TOTP, "Criar chave de API exige o código do 2FA.") {
		return
	}
	secret := apiKeyPrefix + randHex(24)
	now := time.Now().UTC()
	k := &APIKey{ID: randHex(4), Name: in.Name, Hash: sha256Hex(secret), Hint: secret[len(secret)-4:], Scopes: scopes,
		Servers: servers, IPs: ips, CreatedAt: now}
	vence := "sem prazo"
	if !in.NoExpiry {
		exp := now.Add(time.Duration(in.Days) * 24 * time.Hour)
		k.ExpiresAt, vence = &exp, exp.Format(time.RFC3339)
	}
	full := false
	a.store.UpdateNow(func(d *Data) {
		if len(d.APIKeys) >= maxAPIKeys { // revogadas e vencidas dão lugar (a criação e o fim delas ficam na auditoria)
			d.APIKeys = slices.DeleteFunc(d.APIKeys, func(x *APIKey) bool { return !x.active(now) })
		}
		if len(d.APIKeys) >= maxAPIKeys {
			full = true
			return
		}
		d.APIKeys = append(d.APIKeys, k)
		d.addEvent(Event{Kind: "admin", IP: a.clientIP(r), Detail: "Chave de API criada: " + k.Name + " (" + strings.Join(scopes, ",") + ")"})
	})
	if full {
		writeErr(w, 422, "Limite de chaves atingido: revogue alguma que não usa mais.")
		return
	}
	a.auditWrite(AuditEntry{Action: "chave_criada", Actor: "painel", IP: a.clientIP(r), Reason: k.ID + " " + k.Name + " " + strings.Join(scopes, ",") +
		" servidores=" + strings.Join(servers, ",") + " ips=" + strings.Join(ips, ",") + " vence=" + vence, Result: "ok"})
	a.notify("updates", "🔑 Chave de API criada no painel: "+k.Name+" ("+strings.Join(scopes, ",")+", "+vence+")")
	writeJSON(w, 200, map[string]any{"id": k.ID, "secret": secret, "expires_at": k.ExpiresAt})
}

func (a *App) hAPIKeyRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("kid")
	found := false
	a.store.UpdateNow(func(d *Data) {
		for _, k := range d.APIKeys {
			if k.ID == id && k.RevokedAt == nil {
				t := time.Now().UTC()
				k.RevokedAt, found = &t, true
			}
		}
	})
	if !found {
		writeErr(w, 404, "Chave não encontrada ou já revogada.")
		return
	}
	a.auditWrite(AuditEntry{Action: "chave_revogada", Actor: "painel", IP: a.clientIP(r), Reason: id, Result: "ok"})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// hUpdatesPolicy: PUT /api/servers/{id}/updates-policy {no_totp, password, totp}. Tirar a exigência
// do 2FA pede senha + 2FA; voltar a exigir pede só a sessão.
func (a *App) hUpdatesPolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NoTOTP   bool   `json:"no_totp"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	if in.NoTOTP && (!a.confirmAdmin(w, r, in.Password) || !a.requireTOTP(w, r, in.TOTP, "Marcar servidor como teste/CI exige o código do 2FA.")) {
		return
	}
	a.store.UpdateNow(func(d *Data) {
		for _, x := range d.Servers {
			if x.ID == s.ID {
				x.UpdatesNoTOTP = in.NoTOTP
			}
		}
	})
	a.auditWrite(AuditEntry{Action: "politica", Actor: "painel", IP: a.clientIP(r), Server: s.ID, Reason: "updates_no_totp=" + strconv.FormatBool(in.NoTOTP), Result: "ok"})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hAuditList(w http.ResponseWriter, r *http.Request) {
	list, ok := auditTail(a.auditPath(), 200)
	writeJSON(w, 200, map[string]any{"entries": list, "chain_ok": ok})
}
