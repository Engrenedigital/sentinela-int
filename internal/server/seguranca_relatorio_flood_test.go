package server

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"sentinela/internal/report"
)

// Regressões da issue de relatórios do agente (rotas que sobraram): os alertas tipados
// (firewall, fail2ban, SSH, disco) também têm limite de notificações, e o agente de um
// servidor não expulsa o histórico dos outros quando há muitos servidores cadastrados.
// Ver docs/ISSUES-SEGURANCA.md.

func TestSegurancaRelatorioAlertaTipadoAlternado(t *testing.T) {
	a, st := appRelatorio(t, true)
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)

	// liga e desliga tudo a cada relatório: cada troca vira um alerta tipado
	for i := 0; i < 400; i++ {
		rep := report.Report{}
		on := i%2 == 0
		rep.Firewall.Active, rep.Firewall.Kind = on, "ufw"
		rep.Fail2ban.Active = on
		rep.SSHD.PasswordAuth = map[bool]string{true: "no", false: "yes"}[on]
		rep.SSHD.PermitRootLogin = map[bool]string{true: "prohibit-password", false: "yes"}[on]
		rep.DiskTotalGB, rep.DiskUsedGB = 100, map[bool]float64{true: 10, false: 95}[on]
		enviaRelatorio(t, a, rep)
	}
	out := logBuf.String()
	if n := strings.Count(out, "ALERTA [security]"); n > maxNewIPNotify {
		t.Fatalf("%d notificações de segurança de um agente só (limite %d por janela)", n, maxNewIPNotify)
	}
	if n := strings.Count(out, "ALERTA [disk]"); n > maxNewIPNotify {
		t.Fatalf("%d notificações de disco de um agente só (limite %d por janela)", n, maxNewIPNotify)
	}
	if strings.Count(out, "ALERTA [security]") == 0 || strings.Count(out, "ALERTA [disk]") == 0 {
		t.Fatal("o limite não pode calar o primeiro alerta")
	}
	st.View(func(d *Data) {
		var s1 int
		for _, e := range d.Events {
			if e.ServerID == "s1" {
				s1++
			}
		}
		if s1 > maxServerEvents {
			t.Fatalf("s1 com %d eventos (cota %d)", s1, maxServerEvents)
		}
	})
	// o limite é por servidor: outro servidor continua avisando
	if !a.allowAgentNotify("s2", "security") {
		t.Fatal("o limite de s1 calou os alertas de s2")
	}
}

func TestSegurancaRelatorioMuitosServidoresTetoGeral(t *testing.T) {
	a, st := appRelatorio(t, true)
	st.Update(func(d *Data) {
		for k := 0; k < 5; k++ {
			id := fmt.Sprintf("o%d", k)
			d.Servers = append(d.Servers, &Server{ID: id, Name: id})
			for i := 0; i < 900; i++ {
				d.addEvent(Event{ServerID: id, Kind: "ssh_login", User: "root", IP: "203.0.113.1"})
			}
		}
	})
	contaOutros := func() (n int) {
		st.View(func(d *Data) {
			for _, e := range d.Events {
				if strings.HasPrefix(e.ServerID, "o") {
					n++
				}
			}
		})
		return n
	}
	antes := contaOutros()
	now := time.Now().UTC()
	for r := 0; r < 40; r++ {
		rep := report.Report{}
		for i := 0; i < maxReportLogins; i++ {
			rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-time.Duration(i) * time.Second), User: "x",
				IP: fmt.Sprintf("10.%d.%d.%d", r, i/250, i%250+1)})
		}
		enviaRelatorio(t, a, rep)
	}
	if depois := contaOutros(); depois < antes {
		t.Fatalf("o agente de s1 expulsou %d eventos de outros servidores", antes-depois)
	}
}

// falhas de login no painel (vindas de muitos IPs) também não expulsam o histórico dos servidores.
func TestSegurancaFalhasDoPainelNaoApagamServidores(t *testing.T) {
	_, st := appRelatorio(t, true)
	st.Update(func(d *Data) {
		for i := 0; i < maxEvents; i++ {
			d.addLoginFail(fmt.Sprintf("192.0.%d.%d", i/250, i%250+1))
		}
		var semServidor, s2 int
		for _, e := range d.Events {
			if e.Kind == "panel_fail" {
				semServidor++
			}
			if e.ServerID == "s2" {
				s2++
			}
		}
		if semServidor > maxServerEvents || s2 != 2 {
			t.Fatalf("falhas do painel: %d eventos sem servidor, s2 com %d de 2", semServidor, s2)
		}
	})
}

// o primeiro relatório traz os logins da janela do agente (7 dias): o IP habitual visto há
// 3 dias é aprendido e não vira "IP novo" depois.
func TestSegurancaRelatorioAprendeJanelaDoAgente(t *testing.T) {
	a, st := appRelatorio(t, false)
	now := time.Now().UTC()
	velho := report.Login{Time: now.Add(-72 * time.Hour), User: "deploy", IP: "203.0.113.20", Method: "publickey"}
	enviaRelatorio(t, a, report.Report{Logins: []report.Login{velho}})
	enviaRelatorio(t, a, report.Report{Logins: []report.Login{{Time: now, User: "deploy", IP: "203.0.113.20", Method: "publickey"}}})
	st.View(func(d *Data) {
		for _, e := range d.Events {
			if e.ServerID == "s1" && (e.NewIP || e.Kind == "alert") {
				t.Fatalf("IP habitual de 3 dias atrás tratado como novo: %+v", e)
			}
		}
	})
}
