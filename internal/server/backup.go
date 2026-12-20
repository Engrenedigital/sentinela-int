package server

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"sentinela/internal/report"
)

const (
	backupGrace    = 5 * time.Minute  // depois de voltar, tempo até poder dizer "vigia parado"
	backupStale    = time.Hour        // gerado_em mais velho que isto: vigia parado
	backupSkew     = 10 * time.Minute // tolerância para datas no futuro
	maxBackupKept  = 2 * report.MaxBackupItems
	backupFailed   = "falhou"
	backupSmall    = "pequeno"
	backupLate     = "faltou"
	backupVanished = "sumiu"
)

// BackupWatch é o que o painel guarda de um servidor com "vigiar backup". Nunca é alterado
// no lugar (evalBackup troca o ponteiro): as telas o leem fora da trava do store.
type BackupWatch struct {
	Dead    bool           `json:"dead,omitempty"` // "vigia parado" já avisado
	Why     string         `json:"why,omitempty"`
	UpSince *time.Time     `json:"up_since,omitempty"`
	Items   []BackupStatus `json:"items,omitempty"`
}

type BackupStatus struct {
	Name    string     `json:"name"`
	Problem string     `json:"problem,omitempty"` // "", faltou, falhou, pequeno ou sumiu
	LastOK  *time.Time `json:"last_ok,omitempty"`
	ValidH  int        `json:"valid_h"`
	Size    int64      `json:"size"`
}

func ageText(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("há %d min", max(0, int(d/time.Minute)))
	}
	return fmt.Sprintf("há %d h", int(d/time.Hour))
}

func lastOKText(t *time.Time, now time.Time) string {
	switch {
	case t == nil:
		return "nunca houve cópia boa"
	case t.Sub(now) > backupSkew:
		return "data do último bom está no futuro"
	}
	return "último bom " + ageText(now.Sub(*t))
}

// backupDead diz por que não dá para confiar no que o agente mandou ("" = dá).
func backupDead(s *Server, now time.Time) string {
	switch {
	case s.AgentTokenHash == "":
		return "o servidor não tem agente"
	case s.LastSeen == nil || s.Report == nil:
		return "o agente nunca enviou dados"
	case s.Report.Backup == nil:
		return "o agente precisa ser atualizado"
	}
	b := s.Report.Backup
	switch {
	case b.State == report.BackupAbsent:
		return "o arquivo de estado não existe"
	case b.State != report.BackupOK || b.GeneratedAt == nil:
		return "arquivo de estado ilegível: " + b.Clean().Reason
	case now.Sub(*b.GeneratedAt) > backupStale:
		return "o estado não é atualizado " + ageText(now.Sub(*b.GeneratedAt))
	case b.GeneratedAt.Sub(now) > backupSkew:
		return "o estado tem data no futuro"
	}
	return ""
}

func backupProblem(it report.BackupItem, now time.Time) string {
	switch {
	case it.Problem == "falhou":
		return backupFailed
	case it.Problem == "pequena":
		return backupSmall
	case it.LastOK == nil, it.LastOK.Sub(now) > backupSkew, now.Sub(*it.LastOK) > time.Duration(it.ValidH)*time.Hour:
		return backupLate
	}
	return ""
}

func backupLine(server, item, problem string, last *time.Time, now time.Time) string {
	head := "⚠️ Backup " + server + "/" + item + ": "
	switch problem {
	case backupFailed:
		return head + "falhou"
	case backupSmall:
		return head + "veio pequeno"
	case backupVanished:
		return head + "sumiu da lista (" + lastOKText(last, now) + ")"
	}
	return head + "faltou (" + lastOKText(last, now) + ")"
}

// evalBackup compara o que o agente mandou com o que já foi avisado, pelo relógio do painel.
// Devolve as linhas a avisar e se o estado guardado mudou. Chamar com a trava do store.
func evalBackup(s *Server, now time.Time) (msgs []string, changed bool) {
	old := s.Backup
	if !s.WatchBackup {
		s.Backup = nil
		return nil, old != nil
	}
	w := BackupWatch{}
	if old != nil {
		w = *old
		w.Items = slices.Clone(old.Items)
	}
	defer func() {
		if old == nil || !reflect.DeepEqual(*old, w) {
			s.Backup, changed = &w, true
		}
	}()

	// Servidor fora do ar: o aviso "fora do ar" já cobre.
	down := s.AgentTokenHash != "" && s.LastSeen != nil && now.Sub(*s.LastSeen) >= offlineAfter ||
		s.AgentTokenHash == "" && s.State == "offline"
	if down {
		w.UpSince = nil
		return
	}
	if w.UpSince == nil {
		t := now
		w.UpSince = &t
	}
	if why := backupDead(s, now); why != "" {
		if !w.Dead && now.Sub(*w.UpSince) >= backupGrace {
			w.Dead = true
			msgs = append(msgs, "⚠️ Backup "+s.Name+": vigia parado ("+why+")")
		}
		if w.Dead {
			// guarda o motivo sem a idade, que mudaria a cada volta do laço
			w.Why, _, _ = strings.Cut(why, " há ")
		}
		return // sem estado confiável, os itens ficam como estavam
	}
	if w.Dead {
		w.Dead, w.Why = false, ""
		msgs = append(msgs, "✅ Backup "+s.Name+": vigia voltou")
	}

	b := s.Report.Backup
	idx := map[string]int{}
	for i, it := range w.Items {
		idx[it.Name] = i
	}
	present := map[string]bool{}
	for _, it := range b.Items {
		present[it.Name] = true
		cur := BackupStatus{Name: it.Name, Problem: backupProblem(it, now), LastOK: it.LastOK, ValidH: it.ValidH, Size: it.Size}
		prev := ""
		if i, ok := idx[it.Name]; ok {
			prev = w.Items[i].Problem
			w.Items[i] = cur
		} else {
			w.Items = append(w.Items, cur)
		}
		switch {
		case prev == "" && cur.Problem != "":
			msgs = append(msgs, backupLine(s.Name, it.Name, cur.Problem, it.LastOK, now))
		case prev != "" && cur.Problem == "":
			msgs = append(msgs, "✅ Backup "+s.Name+"/"+it.Name+": voltou ("+lastOKText(it.LastOK, now)+")")
		}
	}
	for i, it := range w.Items {
		if !present[it.Name] && it.Problem != backupVanished {
			if it.Problem == "" {
				msgs = append(msgs, backupLine(s.Name, it.Name, backupVanished, it.LastOK, now))
			}
			w.Items[i].Problem = backupVanished
		}
	}
	// Um agente que troca os nomes a cada envio não faz o estado crescer sem fim.
	for extra := len(w.Items) - maxBackupKept; extra > 0; extra-- {
		i := slices.IndexFunc(w.Items, func(x BackupStatus) bool { return !present[x.Name] })
		w.Items = slices.Delete(w.Items, i, i+1)
	}
	return
}

// restartBackupGrace: agente trocado ainda não enviou nada; recomeça a carência.
func restartBackupGrace(s *Server) {
	if s.Backup != nil {
		w := *s.Backup
		w.UpSince = nil
		s.Backup = &w
	}
}

// keepBackup leva o estado guardado (s) para a edição (upd): o relatório pode ter chegado
// enquanto a conexão era validada. Desmarcar limpa; agente trocado recomeça a carência.
func keepBackup(upd, s *Server) {
	upd.Backup = s.Backup
	if !upd.WatchBackup {
		upd.Backup = nil
	} else if upd.AgentTokenHash != s.AgentTokenHash {
		restartBackupGrace(upd)
	}
}

// clock é o relógio da vigia de backup (os testes trocam nowFn).
func (a *App) clock() time.Time {
	if a.nowFn != nil {
		return a.nowFn().UTC()
	}
	return time.Now().UTC()
}

// backupEvents registra as linhas de um servidor nos eventos. Com a trava do store.
func backupEvents(d *Data, s *Server, msgs []string) {
	if len(msgs) == 0 {
		return
	}
	for _, m := range msgs {
		d.addEvent(Event{ServerID: s.ID, Kind: "alert", Detail: m})
	}
	d.trimServerEvents(s.ID, maxServerEvents)
}

// notifyBackup manda as linhas de um servidor numa mensagem só. Fora da trava do store.
func (a *App) notifyBackup(sid string, msgs []string) {
	if len(msgs) > 0 && a.allowAgentNotify(sid, "backup") {
		a.notify("backup", strings.Join(msgs, "\n"))
	}
}

// checkBackups roda no laço periódico: o atraso aparece mesmo sem relatório novo.
func (a *App) checkBackups() {
	now := a.clock()
	alerts := map[string][]string{}
	a.store.UpdateIf(func(d *Data) (dirty bool) {
		for _, s := range d.Servers {
			msgs, changed := evalBackup(s, now)
			dirty = dirty || changed
			if len(msgs) > 0 {
				backupEvents(d, s, msgs)
				alerts[s.ID] = msgs
			}
		}
		return dirty
	})
	for sid, msgs := range alerts {
		a.notifyBackup(sid, msgs)
	}
}
