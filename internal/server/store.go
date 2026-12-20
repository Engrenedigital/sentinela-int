package server

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"sentinela/internal/report"
)

type Admin struct {
	Salt        string `json:"salt"`
	Hash        string `json:"hash"`
	Iter        int    `json:"iter"`
	TOTPEnc     string `json:"totp_enc,omitempty"`
	TOTPEnabled bool   `json:"totp_enabled"`
	TOTPLast    int64  `json:"totp_last,omitempty"` // último passo TOTP aceito: o mesmo código não vale duas vezes
}

type Check struct {
	Time  time.Time `json:"time"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
	Info  string    `json:"info,omitempty"`
}

type Server struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	User      string   `json:"user"`
	AuthType  string   `json:"auth_type"` // password | key | panel_key
	Tags      []string `json:"tags"`
	Notes     string   `json:"notes"`
	Privilege string   `json:"privilege"` // root | sudo-nopass | sudo-pass

	// Segredos: sempre cifrados com a chave mestra (AES-256-GCM).
	PasswordEnc   string `json:"password_enc,omitempty"`
	KeyEnc        string `json:"key_enc,omitempty"`
	PassphraseEnc string `json:"passphrase_enc,omitempty"`

	HostKey   string `json:"host_key"` // chave pública do servidor, fixada no cadastro
	HostKeyFP string `json:"host_key_fp"`

	AgentTokenHash string         `json:"agent_token_hash,omitempty"`
	LastSeen       *time.Time     `json:"last_seen,omitempty"`
	Report         *report.Report `json:"report,omitempty"`

	CreatedAt       time.Time  `json:"created_at"`
	LastCheck       *Check     `json:"last_check,omitempty"`
	LastPanelAccess *time.Time `json:"last_panel_access,omitempty"`
	State           string     `json:"state"` // último estado notificado: online | offline | ""
	KnownIPs        []string   `json:"known_ips"`
	IPsLearned      bool       `json:"ips_learned"`

	// Chave gerada pelo painel e endurecimento do SSH.
	KeyPub        string     `json:"key_pub,omitempty"` // linha do authorized_keys
	KeyFP         string     `json:"key_fp,omitempty"`
	KeyCreatedAt  *time.Time `json:"key_created_at,omitempty"`
	PanelIP       string     `json:"panel_ip,omitempty"` // IP do painel liberado no firewall/fail2ban
	PanelIPAt     *time.Time `json:"panel_ip_at,omitempty"`
	PanelIPInfo   string     `json:"panel_ip_info,omitempty"`
	KeysOnlyAt    *time.Time `json:"keys_only_at,omitempty"`
	KeysOnlyAll   bool       `json:"keys_only_all,omitempty"`
	RestrictedAt  *time.Time `json:"restricted_at,omitempty"` // SSH fechado para todos menos estes IPs
	RestrictedIPs []string   `json:"restricted_ips,omitempty"`
	People        []Person   `json:"people,omitempty"` // acessos SSH de pessoas

	// Containers: ações só com DockerManage ligado; protegidos não podem ser parados/removidos.
	DockerManage    bool     `json:"docker_manage,omitempty"`
	DockerProtected []string `json:"docker_protected,omitempty"` // nomes ou prefixos terminados em "*"

	// Atualizações: por padrão todo servidor é tratado como produção e aplicar exige o código
	// do 2FA. Só o dono (senha + 2FA) liga isto, para servidores de teste/CI.
	UpdatesNoTOTP bool `json:"updates_no_totp,omitempty"`
}

type Event struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	ServerID string    `json:"server_id"`
	Kind     string    `json:"kind"` // ssh_login | panel_session | alert | reveal | admin | panel_fail
	User     string    `json:"user,omitempty"`
	IP       string    `json:"ip,omitempty"`
	Method   string    `json:"method,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Seconds  int       `json:"seconds,omitempty"`
	NewIP    bool      `json:"new_ip,omitempty"`
	Count    int       `json:"count,omitempty"` // panel_fail: tentativas agregadas no mesmo evento
}

type Data struct {
	Admin       *Admin    `json:"admin"`
	PanelKeyEnc string    `json:"panel_key_enc"`
	Servers     []*Server `json:"servers"`
	Events      []Event   `json:"events"`
	NextEventID int64     `json:"next_event_id"`
	Notify      *Notify   `json:"notify,omitempty"`
	Canvas      *Canvas   `json:"canvas,omitempty"`   // desenho do mapa (posições, serviços, conexões, redes)
	APIKeys     []*APIKey `json:"api_keys,omitempty"` // chaves snt_ (só o hash)
}

const maxEvents = 5000

// Eventos de auditoria (ações no painel, credenciais exibidas, sessões de terminal) têm cota
// própria: eventos de origem externa (login errado, relatórios de agente) não os expulsam.
const maxAuditEvents = 2500

func auditKind(k string) bool { return k == "admin" || k == "reveal" || k == "panel_session" }

// Store guarda tudo em um arquivo JSON (0600) com escrita atômica.
// É suficiente para um painel de um usuário; trocar por SQLite/Postgres
// quando houver equipe ou histórico longo.
type Store struct {
	mu    sync.Mutex
	path  string
	d     Data
	dirty bool
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "sentinela.json")}
	raw, err := os.ReadFile(s.path)
	if err == nil {
		if err := json.Unmarshal(raw, &s.d); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	go func() {
		for range time.Tick(5 * time.Second) {
			s.Flush()
		}
	}()
	return s, nil
}

// View lê os dados sob o lock. Não guarde ponteiros de *Server fora da função.
func (s *Store) View(fn func(d *Data)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.d)
}

// Update altera os dados; a gravação em disco acontece em até 5 s.
func (s *Store) Update(fn func(d *Data)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.d)
	s.dirty = true
}

// UpdateIf é o Update para quem pode não mudar nada: só marca para gravar se fn
// devolver true (evita regravar o arquivo de dados por pedido recusado).
func (s *Store) UpdateIf(fn func(d *Data) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn(&s.d) {
		s.dirty = true
	}
}

// UpdateNow altera e grava imediatamente (cadastros, senha, chaves).
func (s *Store) UpdateNow(fn func(d *Data)) {
	s.Update(fn)
	s.Flush()
}

func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return
	}
	raw, err := json.Marshal(&s.d)
	if err == nil {
		tmp := s.path + ".tmp"
		if err = os.WriteFile(tmp, raw, 0o600); err == nil {
			err = os.Rename(tmp, s.path)
		}
	}
	if err != nil {
		log.Printf("ERRO ao gravar dados: %v", err)
		return
	}
	s.dirty = false
}

func (d *Data) server(id string) *Server {
	for _, s := range d.Servers {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func (d *Data) addEvent(e Event) {
	d.NextEventID++
	e.ID = d.NextEventID
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	d.Events = append(d.Events, e)
	// O teto cresce com o número de servidores: cada um tem maxServerEvents garantidos
	// (trimServerEvents), e o agente de um servidor não expulsa o histórico dos outros.
	limit := max(maxEvents, maxAuditEvents+maxServerEvents*(len(d.Servers)+1))
	// Corta em lotes (folga de 5%): separar as cotas percorre a lista toda.
	if len(d.Events) <= limit+limit/20 {
		return
	}
	audit := 0
	for _, x := range d.Events {
		if auditKind(x.Kind) {
			audit++
		}
	}
	// Cada grupo tem garantida a sua cota; o que um não usa fica para o outro.
	keepOther := min(len(d.Events)-audit, max(limit-maxAuditEvents, limit-audit))
	keepAudit := min(audit, limit-keepOther)
	out := make([]Event, keepAudit+keepOther)
	i := len(out)
	for j := len(d.Events) - 1; j >= 0 && i > 0; j-- { // dos mais novos para os mais antigos
		x := d.Events[j]
		if auditKind(x.Kind) {
			if keepAudit == 0 {
				continue
			}
			keepAudit--
		} else {
			if keepOther == 0 {
				continue
			}
			keepOther--
		}
		i--
		out[i] = x
	}
	d.Events = out
}

// maxServerEvents limita os eventos (fora da auditoria) de um mesmo servidor: um agente
// comprometido que manda relatórios seguidos só consegue apagar o histórico dele mesmo
// (o teto geral de addEvent reserva maxServerEvents para cada servidor cadastrado).
const maxServerEvents = 1000

// trimServerEvents mantém só os keep eventos mais novos do servidor id (a auditoria fica).
func (d *Data) trimServerEvents(id string, keep int) {
	d.trimEvents(func(x Event) bool { return x.ServerID == id && !auditKind(x.Kind) }, keep)
}

// trimEvents mantém só os keep eventos mais novos entre os que match aceita.
func (d *Data) trimEvents(match func(Event) bool, keep int) {
	n := 0
	for _, x := range d.Events {
		if match(x) {
			n++
		}
	}
	drop := n - keep
	if drop <= 0 {
		return
	}
	out := d.Events[:0]
	for _, x := range d.Events { // em ordem: os primeiros são os mais antigos
		if drop > 0 && match(x) {
			drop--
			continue
		}
		out = append(out, x)
	}
	clear(d.Events[len(out):])
	d.Events = out
}

// addLoginFail registra login recusado no painel. Falhas repetidas do mesmo IP dentro da
// janela do limitador viram um evento só, com contador, em vez de um evento por tentativa.
func (d *Data) addLoginFail(ip string) {
	now := time.Now().UTC()
	for j := len(d.Events) - 1; j >= 0 && j >= len(d.Events)-500; j-- {
		e := &d.Events[j]
		if now.Sub(e.Time) >= limWindow {
			break
		}
		if e.Kind == "panel_fail" && e.IP == ip {
			e.Count++ // mantém a hora da primeira: a lista segue em ordem cronológica
			e.Detail = fmt.Sprintf("Tentativa de login no painel recusada (%d vezes)", e.Count)
			return
		}
	}
	d.addEvent(Event{Kind: "panel_fail", IP: ip, Count: 1, Detail: "Tentativa de login no painel recusada"})
	// As falhas no painel também têm cota (a vaga extra do teto de addEvent): muitos IPs
	// errando a senha não expulsam o histórico dos servidores.
	d.trimEvents(func(x Event) bool { return x.Kind == "panel_fail" }, maxServerEvents)
}
