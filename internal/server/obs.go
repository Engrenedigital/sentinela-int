package server

import (
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Observações: texto livre de servidores e serviços (o campo "notes" de cada um).

const (
	maxObs = 4000 // em runas

	msgObsMudou = "A observação mudou enquanto você editava. Nada foi sobrescrito."
	msgObsForm  = "Alguém mudou a observação enquanto este formulário estava aberto. Nada do formulário foi salvo: feche, abra de novo e refaça a mudança."
)

func normObs(s string) string {
	return strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), " \t\n")
}

// cleanObs devolve o texto pronto para gravar, ou a mensagem do motivo da recusa.
func cleanObs(s string) (string, string) {
	s = normObs(s)
	if utf8.RuneCountInString(s) > maxObs {
		return "", "Observação longa demais (até 4000 caracteres)."
	}
	if strings.IndexFunc(s, func(r rune) bool { return r != '\n' && r != '\t' && unicode.IsControl(r) }) >= 0 {
		return "", "A observação tem caracteres de controle que não são aceitos."
	}
	return s, ""
}

// mergeObs decide a observação que um formulário completo grava. base é o texto com que ele abriu
// (nil: cliente antigo, vale o do formulário). Quem não mexeu na observação mantém a gravada agora;
// quem mexeu nela enquanto outra pessoa também mexia recebe conflito.
func mergeObs(stored, form string, base *string) (notes string, conflict bool) {
	switch {
	case base == nil:
		return form, false
	case normObs(form) == normObs(*base):
		return stored, false
	case normObs(stored) != normObs(*base):
		return stored, true
	}
	return form, false
}

func writeObsConflict(w http.ResponseWriter, msg, current string) {
	writeJSON(w, http.StatusConflict, map[string]string{"error": msg, "notes": current})
}

// gravaEdicao aplica em s o formulário já validado (upd, partindo de old), dentro do Update.
// Em conflito de observação nada do formulário entra. O agente que este pedido já reinstalou no
// mesmo destino é a exceção: sem o token novo o painel passaria a recusar os envios dele.
func gravaEdicao(s, old, upd *Server, in *serverInput, destChanged bool) (conflict bool) {
	notes, conflict := mergeObs(s.Notes, in.Notes, in.NotesBase)
	if conflict {
		if !destChanged && upd.AgentTokenHash != old.AgentTokenHash {
			s.AgentTokenHash, s.LastSeen, s.State = upd.AgentTokenHash, nil, ""
		}
		return true
	}
	mantemDoAgente(upd, s)
	upd.Notes = notes
	*s = *upd
	return false
}

// saveObs grava só o campo de observação. base é o texto que a pessoa abriu para editar: se o gravado
// já é outro, responde 409 com o atual. find devolve o campo e o nome do dono, ou nil se não existe.
func (a *App) saveObs(w http.ResponseWriter, r *http.Request, id, what, missing string, find func(d *Data) (*string, string)) {
	var in struct {
		Notes *string `json:"notes"`
		Base  *string `json:"base"`
	}
	if !readJSON(w, r, &in, 1<<17) {
		return
	}
	if in.Notes == nil || in.Base == nil {
		writeErr(w, http.StatusBadRequest, "dados inválidos")
		return
	}
	text, msg := cleanObs(*in.Notes)
	if msg != "" {
		writeErr(w, http.StatusUnprocessableEntity, msg)
		return
	}
	found, conflict, current := false, false, ""
	a.store.UpdateNow(func(d *Data) {
		field, name := find(d)
		if field == nil {
			return
		}
		found = true
		if normObs(*field) != normObs(*in.Base) {
			conflict, current = true, *field
			return
		}
		if *field == text {
			return
		}
		*field = text
		d.addEvent(Event{ServerID: id, Kind: "admin", IP: a.clientIP(r), Detail: "Observação alterada: " + what + " " + name})
	})
	switch {
	case !found:
		writeErr(w, http.StatusNotFound, missing)
	case conflict:
		writeObsConflict(w, msgObsMudou, current)
	default:
		writeJSON(w, http.StatusOK, map[string]string{"notes": text})
	}
}

func (a *App) hServerObs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.saveObs(w, r, id, "servidor", "Servidor não encontrado.", func(d *Data) (*string, string) {
		if s := d.server(id); s != nil {
			return &s.Notes, s.Name
		}
		return nil, ""
	})
}

func (a *App) hServiceObs(w http.ResponseWriter, r *http.Request) {
	id := "svc:" + r.PathValue("id")
	a.saveObs(w, r, id, "serviço", "Serviço não encontrado.", func(d *Data) (*string, string) {
		for _, s := range d.canvas().Services {
			if s.ID == id {
				return &s.Notes, s.Name
			}
		}
		return nil, ""
	})
}
