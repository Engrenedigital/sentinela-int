package server

// Hospedagens compartilhadas (Hostinger, HostGator, cPanel…): contas sem root, só com SSH de
// usuário e wp-cli. O painel lista os sites WordPress, mede o que está desatualizado e atualiza
// um site por vez: cópia de segurança, atualização, conferência e volta automática se quebrar.

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed scripts/hospedagem.sh
var hostingScript string

type SiteUpd struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

type Site struct {
	Path    string     `json:"path"`
	URL     string     `json:"url"`
	HTTP    string     `json:"http,omitempty"`
	PHP     string     `json:"php,omitempty"`
	Core    string     `json:"core,omitempty"`
	CoreNew string     `json:"core_new,omitempty"`
	Plugins []SiteUpd  `json:"plugins,omitempty"`
	Themes  []SiteUpd  `json:"themes,omitempty"`
	Err     string     `json:"err,omitempty"` // não deu para medir: não é o mesmo que "em dia"
	At      *time.Time `json:"at,omitempty"`
}

func (s Site) pending() bool { return s.CoreNew != "" || len(s.Plugins) > 0 || len(s.Themes) > 0 }

type Hosting struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Provider      string     `json:"provider"`
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	User          string     `json:"user"`
	AuthType      string     `json:"auth_type"`
	PasswordEnc   string     `json:"password_enc,omitempty"`
	KeyEnc        string     `json:"key_enc,omitempty"`
	PassphraseEnc string     `json:"passphrase_enc,omitempty"`
	HostKey       string     `json:"host_key"`
	HostKeyFP     string     `json:"host_key_fp"`
	Notes         string     `json:"notes,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	Sites         []Site     `json:"sites,omitempty"`
	ScannedAt     *time.Time `json:"scanned_at,omitempty"`
	ScanTried     *time.Time `json:"scan_tried,omitempty"`
	ScanErr       string     `json:"scan_err,omitempty"`
}

var (
	hostingProviders = map[string]bool{"hostinger": true, "hostgator": true, "cpanel": true, "outra": true}
	reSitePath       = regexp.MustCompile(`^/[A-Za-z0-9._@/-]{1,300}$`)
	reSiteURL        = regexp.MustCompile(`^https?://[A-Za-z0-9./:_-]{1,250}$`)
	reLongURL        = regexp.MustCompile(`(https?://[^/\s]+/)\S{60,}`) // download de plugin pago leva um passe no endereço
	reSiteVer        = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,40}$`)
)

const (
	hostingScanMax   = 60 * time.Minute
	hostingScanEvery = 24 * time.Hour
	hostingMaxSites  = 1000
	hostingMaxBatch  = 100
)

func (d *Data) hosting(id string) *Hosting {
	for _, h := range d.Hostings {
		if h.ID == id {
			return h
		}
	}
	return nil
}

func (a *App) getHosting(id string) (h Hosting, ok bool) {
	a.store.View(func(d *Data) {
		if p := d.hosting(id); p != nil {
			h, ok = *p, true
			h.Sites = append([]Site(nil), p.Sites...)
		}
	})
	return
}

type hostingView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Provider  string     `json:"provider"`
	Host      string     `json:"host"`
	Port      int        `json:"port"`
	User      string     `json:"user"`
	HostKeyFP string     `json:"host_key_fp"`
	Notes     string     `json:"notes"`
	Total     int        `json:"total"`
	Pending   int        `json:"pending"`
	Unread    int        `json:"unread"` // sites que não deu para medir
	Scanning  bool       `json:"scanning"`
	ScannedAt *time.Time `json:"scanned_at,omitempty"`
	ScanErr   string     `json:"scan_err,omitempty"`
	Sites     []Site     `json:"sites,omitempty"`
}

func (a *App) viewHosting(h *Hosting, full bool) hostingView {
	v := hostingView{ID: h.ID, Name: h.Name, Provider: h.Provider, Host: h.Host, Port: h.Port, User: h.User,
		HostKeyFP: h.HostKeyFP, Notes: h.Notes, Total: len(h.Sites), ScannedAt: h.ScannedAt, ScanErr: h.ScanErr}
	for _, s := range h.Sites {
		if s.Err != "" {
			v.Unread++
		} else if s.pending() {
			v.Pending++
		}
	}
	_, v.Scanning = a.busy.Load("medir:" + h.ID)
	if full {
		v.Sites = append([]Site{}, h.Sites...)
	}
	return v
}

func (a *App) hHostings(w http.ResponseWriter, r *http.Request) {
	out := []hostingView{}
	a.store.View(func(d *Data) {
		for _, h := range d.Hostings {
			out = append(out, a.viewHosting(h, false))
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, 200, out)
}

func (a *App) hHosting(w http.ResponseWriter, r *http.Request) {
	h, ok := a.getHosting(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Hospedagem não encontrada.")
		return
	}
	writeJSON(w, 200, a.viewHosting(&h, true))
}

func (a *App) hostingParams(h *Hosting) (connParams, error) {
	p := connParams{Host: h.Host, Port: h.Port, User: h.User, AuthType: h.AuthType}
	var err error
	if p.Password, err = a.vault.Open(h.PasswordEnc, h.ID+":password"); err != nil {
		return p, err
	}
	if p.Key, err = a.vault.Open(h.KeyEnc, h.ID+":key"); err != nil {
		return p, err
	}
	if p.Passphrase, err = a.vault.Open(h.PassphraseEnc, h.ID+":passphrase"); err != nil {
		return p, err
	}
	p.HostKey, err = base64.StdEncoding.DecodeString(h.HostKey)
	if err == nil && len(p.HostKey) == 0 {
		err = errors.New("hospedagem sem a chave do servidor fixada; cadastre de novo")
	}
	return p, err
}

// openHosting conecta e deixa a versão atual do script na conta.
func (a *App) openHosting(h *Hosting) (*ssh.Client, error) {
	p, err := a.hostingParams(h)
	if err != nil {
		return nil, err
	}
	c, _, err := a.dial(p)
	if err != nil {
		return nil, err
	}
	if err := putHostingScript(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// O arquivo é trocado de uma vez (mv): uma atualização em andamento segue com o que abriu.
func putHostingScript(c *ssh.Client) error {
	const up = `umask 077; mkdir -p ~/.sentinela && cat > ~/.sentinela/h.$$ && mv ~/.sentinela/h.$$ ~/.sentinela/hospedagem.sh && command -v bash flock setsid tar curl >/dev/null && echo @PRONTO`
	out, err := sshRun(c, up, []byte(hostingScript), 30*time.Second)
	if err != nil || !strings.Contains(out, "@PRONTO") {
		return errors.New("a conta não aceitou o script do painel (precisa de SSH com bash, flock, tar e curl): " + lastLine(out))
	}
	return nil
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	t := strings.ToValidUTF8(strings.TrimSpace(l[len(l)-1]), "")
	if len(t) > 200 {
		t = strings.ToValidUTF8(t[:200], "")
	}
	return t
}

func (a *App) hHostingCreate(w http.ResponseWriter, r *http.Request) {
	var totp bool
	a.store.View(func(d *Data) { totp = d.Admin != nil && d.Admin.TOTPEnabled })
	if !totp {
		writeErr(w, 422, "Ligue o 2FA (Configurações) antes de cadastrar hospedagens.")
		return
	}
	var in struct {
		serverInput
		Provider string `json:"provider"`
	}
	if !readJSON(w, r, &in, 1<<20) {
		return
	}
	if msg := in.clean(); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	if !hostingProviders[in.Provider] {
		writeErr(w, 422, "Escolha o provedor da hospedagem.")
		return
	}
	dup := false
	a.store.View(func(d *Data) {
		for _, h := range d.Hostings {
			dup = dup || (h.Host == in.Host && h.Port == in.Port && h.User == in.User)
		}
	})
	if dup {
		writeErr(w, 409, "Esta conta já está cadastrada.")
		return
	}
	p := connParams{Host: in.Host, Port: in.Port, User: in.User, AuthType: in.AuthType,
		Password: in.Password, Key: in.PrivateKey, Passphrase: in.Passphrase}
	c, hostKey, err := a.dial(p)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	if err := putHostingScript(c); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	h := &Hosting{ID: randHex(8), Name: in.Name, Provider: in.Provider, Host: in.Host, Port: in.Port, User: in.User,
		AuthType: in.AuthType, Notes: in.Notes, CreatedAt: time.Now().UTC(),
		HostKey: base64.StdEncoding.EncodeToString(hostKey.Marshal()), HostKeyFP: ssh.FingerprintSHA256(hostKey)}
	h.PasswordEnc = a.vault.Seal(p.Password, h.ID+":password")
	h.KeyEnc = a.vault.Seal(p.Key, h.ID+":key")
	h.PassphraseEnc = a.vault.Seal(p.Passphrase, h.ID+":passphrase")
	a.store.UpdateNow(func(d *Data) {
		d.Hostings = append(d.Hostings, h)
		d.addEvent(Event{ServerID: h.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Hospedagem cadastrada: " + h.Name})
	})
	v, _ := a.getHosting(h.ID)
	writeJSON(w, 200, map[string]any{"hosting": a.viewHosting(&v, false)})
}

func (a *App) hHostingDelete(w http.ResponseWriter, r *http.Request) {
	id, name := r.PathValue("id"), ""
	a.store.UpdateNow(func(d *Data) {
		for i, h := range d.Hostings {
			if h.ID == id {
				name = h.Name
				d.Hostings = append(d.Hostings[:i:i], d.Hostings[i+1:]...)
				c := d.canvas()
				delete(c.Pos, id)
				delete(c.NodeNet, id)
				links := c.Links[:0:0]
				for _, l := range c.Links {
					if l.From != id && l.To != id {
						links = append(links, l)
					}
				}
				c.Links = links
				d.addEvent(Event{ServerID: id, Kind: "admin", IP: a.clientIP(r), Detail: "Hospedagem removida do painel: " + name})
				return
			}
		}
	})
	if name == "" {
		writeErr(w, 404, "Hospedagem não encontrada.")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- medição ----------

func parseUpdList(s string) []SiteUpd {
	var out []SiteUpd
	for _, it := range strings.Split(s, ";") {
		f := strings.Split(it, ",")
		if len(f) == 3 && reSiteVer.MatchString(f[0]) && (f[1] == "" || reSiteVer.MatchString(f[1])) && reSiteVer.MatchString(f[2]) {
			out = append(out, SiteUpd{f[0], f[1], f[2]})
		}
	}
	return out
}

// parseSites lê as linhas @S. Tudo vem da hospedagem (pode estar invadida): o que foge do
// formato é descartado. done: a medição chegou ao fim.
func parseSites(out string, now time.Time) (sites []Site, done bool) {
	for _, l := range strings.Split(strings.ToValidUTF8(out, ""), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "@FIM" {
			done = true
		}
		f := strings.Split(l, "\t")
		if len(f) != 10 || f[0] != "@S" || !reSitePath.MatchString(f[1]) || strings.Contains(f[1], "..") || len(sites) >= hostingMaxSites {
			continue
		}
		s := Site{Path: f[1], HTTP: f[3], PHP: f[4], Core: f[5], CoreNew: f[6], Plugins: parseUpdList(f[7]), Themes: parseUpdList(f[8]), Err: lastLine(f[9]), At: &now}
		if reSiteURL.MatchString(f[2]) {
			s.URL = f[2]
		}
		for _, v := range []*string{&s.HTTP, &s.PHP, &s.Core, &s.CoreNew} {
			if !reSiteVer.MatchString(*v) {
				*v = ""
			}
		}
		if s.Core == "" && s.Err == "" {
			s.Err = "não consegui ler a versão do WordPress"
		}
		sites = append(sites, s)
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Path < sites[j].Path })
	return
}

func (a *App) scanHosting(id string) {
	if _, busy := a.busy.LoadOrStore("medir:"+id, true); busy {
		return
	}
	defer a.busy.Delete("medir:" + id)
	h, ok := a.getHosting(id)
	if !ok {
		return
	}
	now := time.Now().UTC()
	a.store.Update(func(d *Data) {
		if p := d.hosting(id); p != nil {
			p.ScanTried = &now
		}
	})
	var sites []Site
	msg := ""
	c, err := a.openHosting(&h)
	if err != nil {
		msg = err.Error()
	} else {
		defer c.Close()
		out, err := sshRun(c, "bash ~/.sentinela/hospedagem.sh medir </dev/null 2>/dev/null", nil, hostingScanMax)
		var done bool
		if sites, done = parseSites(out, time.Now().UTC()); !done {
			msg = "a medição parou no meio"
			if err != nil {
				msg += ": " + err.Error()
			}
		}
	}
	a.store.Update(func(d *Data) {
		p := d.hosting(id)
		if p == nil {
			return
		}
		p.ScanErr = msg
		if msg == "" {
			at := time.Now().UTC()
			p.Sites, p.ScannedAt = sites, &at
		} else {
			mergeSites(p, sites)
		}
	})
	if msg != "" {
		log.Printf("hospedagem %s: %s", h.Name, msg)
	}
}

// mergeSites atualiza só os sites já conhecidos (medição parcial ou depois de atualizar).
func mergeSites(h *Hosting, sites []Site) {
	for _, s := range sites {
		for i := range h.Sites {
			if h.Sites[i].Path == s.Path {
				h.Sites[i] = s
			}
		}
	}
}

func (a *App) hHostingScan(w http.ResponseWriter, r *http.Request) {
	h, ok := a.getHosting(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Hospedagem não encontrada.")
		return
	}
	go a.scanHosting(h.ID)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// scanDue mede de novo, uma por vez, quem não foi medido nas últimas 24 horas.
func (a *App) scanDue() {
	if _, busy := a.busy.LoadOrStore("medir-todas", true); busy {
		return
	}
	go func() {
		defer a.busy.Delete("medir-todas")
		var due []string
		a.store.View(func(d *Data) {
			for _, h := range d.Hostings {
				if h.ScanTried == nil || time.Since(*h.ScanTried) > hostingScanEvery {
					due = append(due, h.ID)
				}
			}
		})
		for _, id := range due {
			a.scanHosting(id)
		}
	}()
}

// ---------- atualização ----------

// validSites: só caminhos que a medição encontrou nesta conta.
func validSites(h Hosting, in []string) ([]string, string) {
	known := map[string]bool{}
	for _, s := range h.Sites {
		known[s.Path] = true
	}
	seen, out := map[string]bool{}, []string{}
	for _, p := range in {
		if !known[p] || !reSitePath.MatchString(p) {
			return nil, "Site desconhecido nesta hospedagem: meça de novo."
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 || len(out) > hostingMaxBatch {
		return nil, "Escolha de 1 a " + strconv.Itoa(hostingMaxBatch) + " sites."
	}
	return out, ""
}

// hHostingUpdate: POST /api/hostings/{id}/update {password, totp, sites}. Sempre pede o 2FA.
func (a *App) hHostingUpdate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string   `json:"password"`
		TOTP     string   `json:"totp"`
		Sites    []string `json:"sites"`
	}
	if !readJSON(w, r, &in, 1<<17) {
		return
	}
	h, ok := a.getHosting(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Hospedagem não encontrada.")
		return
	}
	list, msg := validSites(h, in.Sites)
	if msg != "" {
		writeErr(w, 422, msg)
		return
	}
	if !a.confirmAdmin(w, r, in.Password) || !a.confirmSiteTOTP(w, r, in.TOTP) {
		return
	}
	ip := a.clientIP(r)
	e := a.startHostingUpdate(h, list)
	if e != nil {
		writeErr(w, e.code, e.msg)
		return
	}
	detail := "Atualização de " + strconv.Itoa(len(list)) + " site(s) iniciada em " + h.Name + ": " + strings.Join(list, " ")
	if len(detail) > 600 {
		detail = strings.ToValidUTF8(detail[:600], "") + "…"
	}
	a.store.Update(func(d *Data) { d.addEvent(Event{ServerID: h.ID, Kind: "admin", IP: ip, Detail: detail}) })
	a.notify("updates", "🔄 "+detail)
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(list)})
}

type hostErr struct {
	code int
	msg  string
}

// confirmSiteTOTP confere o código do 2FA (com limite de tentativas; cada código vale uma vez).
func (a *App) confirmSiteTOTP(w http.ResponseWriter, r *http.Request, code string) bool {
	var enc string
	var on bool
	a.store.View(func(d *Data) {
		if d.Admin != nil {
			enc, on = d.Admin.TOTPEnc, d.Admin.TOTPEnabled
		}
	})
	if !on {
		writeErr(w, 403, "Ligue o 2FA (Configurações): atualizar sites exige o código.")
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
		writeErr(w, 403, "Código do 2FA incorreto ou já usado.")
		return false
	}
	return true
}

func (a *App) startHostingUpdate(h Hosting, list []string) *hostErr {
	unlock, ok := a.lockServer(h.ID)
	if !ok {
		return &hostErr{code: 409, msg: "Já existe uma alteração em andamento nesta hospedagem."}
	}
	defer unlock()
	c, err := a.openHosting(&h)
	if err != nil {
		return &hostErr{code: 422, msg: err.Error()}
	}
	defer c.Close()
	out, err := sshRun(c, "umask 077; cat > ~/.sentinela/lista.nova && bash ~/.sentinela/hospedagem.sh iniciar </dev/null", []byte(strings.Join(list, "\n")+"\n"), 40*time.Second)
	switch {
	case strings.Contains(out, "@OCUPADO"):
		return &hostErr{code: 409, msg: "Já existe uma atualização rodando nesta hospedagem; espere terminar."}
	case err != nil || !strings.Contains(out, "@INICIADO"):
		return &hostErr{code: 422, msg: "Não consegui iniciar a atualização: " + lastLine(out)}
	}
	return nil
}

type siteResult struct {
	Path   string `json:"path"`
	Step   string `json:"step,omitempty"`
	Result string `json:"result,omitempty"` // ok | voltou | recusado | erro
	Msg    string `json:"msg,omitempty"`
}

type hostingJob struct {
	Running     bool         `json:"running"`
	Interrupted bool         `json:"interrupted"` // parou sem chegar ao fim (a hospedagem matou o processo)
	Sites       []siteResult `json:"sites"`
	Log         string       `json:"log"`
}

func parseHostingJob(out string) hostingJob {
	j := hostingJob{Sites: []siteResult{}}
	out = strings.ToValidUTF8(out, "")
	head, rest, _ := strings.Cut(out, "\n")
	j.Running = strings.Contains(head, "@RODANDO")
	idx, done := map[string]int{}, false
	var lg []string
	for _, l := range strings.Split(rest, "\n") {
		l = strings.TrimRight(l, "\r")
		f := strings.Split(l, "\t")
		switch {
		case l == "@FIM":
			done = true
		case (f[0] == "@E" && len(f) == 3 || f[0] == "@R" && len(f) == 4) && reSitePath.MatchString(f[1]):
			i, ok := idx[f[1]]
			if !ok {
				i = len(j.Sites)
				idx[f[1]] = i
				j.Sites = append(j.Sites, siteResult{Path: f[1]})
			}
			if f[0] == "@E" {
				j.Sites[i].Step = f[2]
				lg = append(lg, "== "+f[1]+": "+f[2])
			} else {
				j.Sites[i].Result, j.Sites[i].Msg = f[2], f[3]
				lg = append(lg, "== "+f[1]+": "+f[2]+": "+f[3])
			}
		case !strings.HasPrefix(l, "@S\t"):
			lg = append(lg, l)
		}
	}
	j.Interrupted = !j.Running && !done && len(j.Sites) > 0
	if len(lg) > 400 {
		lg = lg[len(lg)-400:]
	}
	j.Log = reLongURL.ReplaceAllString(strings.TrimSpace(strings.Join(lg, "\n")), "$1…")
	return j
}

func (a *App) hHostingStatus(w http.ResponseWriter, r *http.Request) {
	h, ok := a.getHosting(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Hospedagem não encontrada.")
		return
	}
	p, err := a.hostingParams(&h)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	c, _, err := a.dial(p)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	out, _ := sshRun(c, "bash ~/.sentinela/hospedagem.sh status </dev/null 2>/dev/null", nil, 40*time.Second)
	i := strings.Index(out, "@RODANDO")
	if i < 0 {
		i = strings.Index(out, "@PARADO")
	}
	if i < 0 {
		writeErr(w, 422, "A hospedagem não respondeu ao pedido de andamento.")
		return
	}
	j := parseHostingJob(out[i:])
	a.mergeJob(h.ID, out[i:])
	writeJSON(w, 200, j)
}

// mergeJob grava a medição feita no fim de cada site. O log antigo continua na conta: só vale
// se foi escrito depois que a última medição completa começou.
func (a *App) mergeJob(id, out string) {
	head, _, _ := strings.Cut(out, "\n")
	_, ts, _ := strings.Cut(strings.TrimSpace(head), "\t")
	sec, _ := strconv.ParseInt(ts, 10, 64)
	at := time.Unix(sec, 0).UTC()
	sites, _ := parseSites(out, at)
	if len(sites) == 0 {
		return
	}
	a.store.Update(func(d *Data) {
		if h := d.hosting(id); h != nil && (h.ScanTried == nil || at.After(*h.ScanTried)) {
			mergeSites(h, sites)
		}
	})
}
