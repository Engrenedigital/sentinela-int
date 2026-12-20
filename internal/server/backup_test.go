package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"sentinela/internal/report"
)

var t0 = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

type relogio struct{ t time.Time }

func (r *relogio) now() time.Time        { return r.t }
func (r *relogio) passa(d time.Duration) { r.t = r.t.Add(d) }
func ha(r *relogio, d time.Duration) *time.Time {
	t := r.t.Add(-d)
	return &t
}

// painelBackup: servidor s1 com agente e a marca ligada; cada aviso vira evento, onde o teste lê.
func painelBackup(t *testing.T) (*App, *relogio) {
	t.Helper()
	a, st := appRelatorio(t, true)
	c := &relogio{t: t0}
	a.nowFn = c.now
	st.Update(func(d *Data) {
		s := d.Servers[0]
		s.WatchBackup, s.Port, s.User, s.AuthType = true, 22, "root", "panel_key"
	})
	return a, c
}

// avisos devolve os eventos de backup registrados desde a última chamada.
func avisos(a *App) (out []string) {
	a.store.Update(func(d *Data) {
		d.Events = slices.DeleteFunc(d.Events, func(e Event) bool {
			nosso := e.Kind == "alert" && strings.Contains(e.Detail, " Backup ")
			if nosso {
				out = append(out, e.Detail)
			}
			return nosso
		})
	})
	return out
}

func esperaAvisos(t *testing.T, a *App, quer ...string) {
	t.Helper()
	got := avisos(a)
	if strings.Join(got, "\n") != strings.Join(quer, "\n") {
		t.Fatalf("avisos:\n got %q\nquer %q", got, quer)
	}
}

func item(c *relogio, nome string, idade time.Duration, problema string) report.BackupItem {
	return report.BackupItem{Name: nome, LastOK: ha(c, idade), ValidH: 26, Size: 10, Problem: problema}
}

func arquivo(c *relogio, items ...report.BackupItem) *report.Backup {
	g := c.t
	return &report.Backup{State: report.BackupOK, GeneratedAt: &g, Items: items}
}

func envia(t *testing.T, a *App, b *report.Backup) {
	t.Helper()
	enviaRelatorio(t, a, report.Report{Backup: b})
}

func TestBackupTransicoesUmaVezSo(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	esperaAvisos(t, a)

	// primeira leitura já com problema também avisa
	b, c2 := painelBackup(t)
	envia(t, b, arquivo(c2, item(c2, "bancos", 31*time.Hour, "")))
	esperaAvisos(t, b, "⚠️ Backup vitima/bancos: faltou (último bom há 31 h)")

	// atraso aparece sozinho, sem relatório novo (relatório ainda recente, item vence)
	envia(t, a, arquivo(c, item(c, "bancos", 26*time.Hour-time.Minute, "")))
	esperaAvisos(t, a)
	c.passa(2 * time.Minute)
	a.checkBackups()
	esperaAvisos(t, a, "⚠️ Backup vitima/bancos: faltou (último bom há 26 h)")
	a.checkBackups()
	envia(t, a, arquivo(c, item(c, "bancos", 27*time.Hour, "")))
	// faltou -> falhou -> pequeno: sem rajada
	envia(t, a, arquivo(c, item(c, "bancos", 27*time.Hour, "falhou")))
	envia(t, a, arquivo(c, item(c, "bancos", 27*time.Hour, "pequena")))
	esperaAvisos(t, a)
	envia(t, a, arquivo(c, item(c, "bancos", 2*time.Hour, "")))
	envia(t, a, arquivo(c, item(c, "bancos", 2*time.Hour, "")))
	esperaAvisos(t, a, "✅ Backup vitima/bancos: voltou (último bom há 2 h)")

	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "falhou")))
	esperaAvisos(t, a, "⚠️ Backup vitima/bancos: falhou")
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	avisos(a)
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "pequena")))
	esperaAvisos(t, a, "⚠️ Backup vitima/bancos: veio pequeno")
}

func TestBackupNuncaEFuturo(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, report.BackupItem{Name: "novo", ValidH: 26}, item(c, "adiantado", -48*time.Hour, ""),
		item(c, "quase", -5*time.Minute, "")))
	esperaAvisos(t, a, "⚠️ Backup vitima/novo: faltou (nunca houve cópia boa)",
		"⚠️ Backup vitima/adiantado: faltou (data do último bom está no futuro)")
}

func TestBackupItemQueSome(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, ""), item(c, "arquivos", time.Hour, "")))
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	esperaAvisos(t, a, "⚠️ Backup vitima/arquivos: sumiu da lista (último bom há 1 h)")
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, ""), item(c, "arquivos", time.Hour, "")))
	esperaAvisos(t, a, "✅ Backup vitima/arquivos: voltou (último bom há 1 h)")
}

func TestBackupNomesTrocandoNaoCrescemSemFim(t *testing.T) {
	a, c := painelBackup(t)
	for i := 0; i < 200; i++ {
		envia(t, a, arquivo(c, item(c, fmt.Sprintf("n%d", i), time.Hour, "")))
	}
	a.store.View(func(d *Data) {
		if n := len(d.Servers[0].Backup.Items); n > maxBackupKept {
			t.Fatalf("%d itens guardados", n)
		}
	})
}

func TestBackupVigiaParado(t *testing.T) {
	velho := func(c *relogio, d time.Duration) *report.Backup {
		b := arquivo(c, item(c, "bancos", 100*time.Hour, "falhou"))
		g := c.t.Add(-d)
		b.GeneratedAt = &g
		return b
	}
	for nome, caso := range map[string]struct {
		b    func(c *relogio) *report.Backup
		quer string
	}{
		"agente antigo": {func(*relogio) *report.Backup { return nil }, "o agente precisa ser atualizado"},
		"ausente":       {func(*relogio) *report.Backup { return &report.Backup{State: report.BackupAbsent} }, "o arquivo de estado não existe"},
		"ilegível": {func(*relogio) *report.Backup { return report.Unreadable(report.BackupTooBig) },
			"arquivo de estado ilegível: arquivo maior que 64 KiB"},
		"parado":    {func(c *relogio) *report.Backup { return velho(c, 2*time.Hour) }, "o estado não é atualizado há 2 h"},
		"no futuro": {func(c *relogio) *report.Backup { return velho(c, -30*time.Minute) }, "o estado tem data no futuro"},
	} {
		t.Run(nome, func(t *testing.T) {
			a, c := painelBackup(t)
			envia(t, a, caso.b(c))
			esperaAvisos(t, a) // carência: acabou de aparecer
			c.passa(backupGrace)
			a.store.Update(func(d *Data) { n := c.t; d.Servers[0].LastSeen = &n })
			a.checkBackups()
			// um aviso por servidor, nada por item; a idade do "parado" já andou 5 min
			esperaAvisos(t, a, "⚠️ Backup vitima: vigia parado ("+caso.quer+")")
			a.checkBackups()
			envia(t, a, caso.b(c))
			esperaAvisos(t, a)
			envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
			esperaAvisos(t, a, "✅ Backup vitima: vigia voltou")
		})
	}
}

// O painel não confia no agente: o que passa dos limites vira "ilegível" e nada dele é repetido.
func TestBackupPainelValidaDeNovo(t *testing.T) {
	a, c := painelBackup(t)
	g := c.t.Format(time.RFC3339)
	for _, cru := range []string{
		`{"estado":"ok","gerado_em":"` + g + `","itens":[{"nome":"<img src=x>","validade_h":1}]}`,
		`{"estado":"ilegivel","motivo":"*texto do agente*"}`,
		`{"estado":"*texto do agente*"}`,
		`{"estado":"ok","gerado_em":"` + g + `","itens":[{"nome":"a","validade_h":100000}]}`,
		`{"estado":"ok","gerado_em":"` + g + `","itens":[{"nome":"a","validade_h":"texto"}]}`,
		`"qualquer coisa"`,
	} {
		req := httptest.NewRequest("POST", "/api/agent/report", strings.NewReader(`{"backup":`+cru+`}`))
		req.Header.Set("Authorization", "Bearer "+tokRelatorio)
		w := httptest.NewRecorder()
		a.hReport(w, req)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", cru, w.Code, w.Body)
		}
		a.store.View(func(d *Data) {
			b := d.Servers[0].Report.Backup
			raw, _ := json.Marshal(b)
			if b.State != report.BackupUnreadable || strings.Contains(string(raw), "img") || strings.Contains(string(raw), "texto do") {
				t.Fatalf("%s: guardado %s", cru, raw)
			}
		})
	}
}

func TestBackupServidorNaoMarcadoCalado(t *testing.T) {
	a, c := painelBackup(t)
	a.store.Update(func(d *Data) { d.Servers[0].WatchBackup = false })
	envia(t, a, arquivo(c, item(c, "bancos", 100*time.Hour, "falhou")))
	envia(t, a, nil)
	c.passa(time.Hour)
	a.checkBackups()
	esperaAvisos(t, a)
	a.store.View(func(d *Data) {
		for _, s := range d.Servers {
			if s.Backup != nil {
				t.Fatalf("%s guardou estado sem a marca", s.Name)
			}
		}
	})
}

func TestBackupForaDoArEVoltando(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	c.passa(48 * time.Hour) // caiu: o item venceu e o arquivo envelheceu
	a.checkBackups()
	esperaAvisos(t, a)

	// voltou com o arquivo ainda velho: carência, sem "vigia parado" nem itens
	velho := arquivo(c, item(c, "bancos", 49*time.Hour, ""))
	g := c.t.Add(-48 * time.Hour)
	velho.GeneratedAt = &g
	envia(t, a, velho)
	esperaAvisos(t, a)
	c.passa(time.Minute)
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	esperaAvisos(t, a)

	// voltou sem o laço ter visto a queda (painel reiniciado): também há carência
	c.passa(3 * time.Hour)
	envia(t, a, velho)
	esperaAvisos(t, a)
}

func TestBackupEdicaoNaoPerdeEstadoEDesmarcarLimpa(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, item(c, "bancos", 31*time.Hour, "")))
	avisos(a)

	edita := func(marca *bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"name": "renomeado", "host": "10.0.0.1", "port": 22, "user": "root",
			"auth_type": "panel_key", "watch_backup": marca})
		req := httptest.NewRequest("PUT", "/api/servers/s1", bytes.NewReader(body))
		req.SetPathValue("id", "s1")
		w := httptest.NewRecorder()
		a.hUpdate(w, req)
		if w.Code != 200 {
			t.Fatalf("edição: %d %s", w.Code, w.Body)
		}
	}
	edita(nil)
	envia(t, a, arquivo(c, item(c, "bancos", 31*time.Hour, "")))
	esperaAvisos(t, a) // não repete

	nao, sim := false, true
	edita(&nao)
	a.store.View(func(d *Data) {
		if d.server("s1").Backup != nil {
			t.Fatal("desmarcar deveria limpar o estado")
		}
	})
	edita(&sim)
	a.checkBackups()
	esperaAvisos(t, a, "⚠️ Backup renomeado/bancos: faltou (último bom há 31 h)")
}

func TestBackupReinstalarAgenteTemCarencia(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, item(c, "bancos", time.Hour, "")))
	c.passa(time.Hour)
	a.store.Update(func(d *Data) {
		s := d.server("s1")
		upd := *s
		upd.AgentTokenHash = "outro"
		keepBackup(&upd, s)
		upd.LastSeen = nil
		*s = upd
	})
	a.checkBackups()
	espera := avisos(a)
	if len(espera) != 0 {
		t.Fatalf("reinstalação não é vigia parado na hora: %q", espera)
	}
	c.passa(backupGrace)
	a.checkBackups()
	esperaAvisos(t, a, "⚠️ Backup vitima: vigia parado (o agente nunca enviou dados)")
}

// O tipo vem ligado e pode ser desligado em Configurações.
func TestBackupTipoDeAviso(t *testing.T) {
	if n := (Notify{}); !n.wants("backup") {
		t.Fatal("o aviso de backup vem ligado")
	}
	if n := (Notify{Kinds: map[string]bool{"backup": false}}); n.wants("backup") {
		t.Fatal("desligar o tipo deveria calar o aviso")
	}
}

// Estado e marca sobrevivem a reiniciar o painel: nada de repetir o aviso.
func TestBackupReabrirPainelNaoRepete(t *testing.T) {
	a, c := painelBackup(t)
	envia(t, a, arquivo(c, item(c, "bancos", 31*time.Hour, "")))
	esperaAvisos(t, a, "⚠️ Backup vitima/bancos: faltou (último bom há 31 h)")
	var raw []byte
	a.store.View(func(d *Data) { raw, _ = json.Marshal(d.Servers[0]) })
	var volta Server
	if err := json.Unmarshal(raw, &volta); err != nil {
		t.Fatal(err)
	}
	a.store.Update(func(d *Data) { d.Servers[0] = &volta })
	a.checkBackups()
	envia(t, a, arquivo(c, item(c, "bancos", 31*time.Hour, "")))
	esperaAvisos(t, a)
}

// O relatório que chega enquanto a edição valida a conexão não é perdido.
func TestBackupEdicaoMantemEstadoNovo(t *testing.T) {
	novo := &BackupWatch{Items: []BackupStatus{{Name: "bancos", Problem: backupLate}}}
	s := &Server{WatchBackup: true, AgentTokenHash: "x", Backup: novo}
	upd := Server{WatchBackup: true, AgentTokenHash: "x", Backup: &BackupWatch{}} // cópia feita antes
	keepBackup(&upd, s)
	if upd.Backup != novo {
		t.Fatalf("a edição gravou o estado velho: %+v", upd.Backup)
	}
}
