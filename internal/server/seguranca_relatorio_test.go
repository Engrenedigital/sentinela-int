package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"sentinela/internal/report"
)

// Regressões da issue de relatórios do agente: relatórios repetidos não apagam o
// histórico dos outros servidores nem disparam notificações sem fim, e a zona do IPv6
// (texto livre) não entra como IP. Ver docs/ISSUES-SEGURANCA.md.

const tokRelatorio = "tok-comprometido-0123456789abcdef0123456789abcdef"

func appRelatorio(t *testing.T, learned bool) (*App, *Store) {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	st.Update(func(d *Data) {
		d.Servers = []*Server{
			{ID: "s1", Name: "vitima", Host: "10.0.0.1", AgentTokenHash: sha256Hex(tokRelatorio), IPsLearned: learned},
			{ID: "s2", Name: "outro", Host: "10.0.0.2"},
		}
		d.addEvent(Event{Kind: "admin", IP: "198.51.100.1", Detail: "Login no painel"})
		d.addEvent(Event{ServerID: "s2", Kind: "ssh_login", User: "root", IP: "203.0.113.9"})
		d.addEvent(Event{ServerID: "s2", Kind: "alert", Detail: "alerta real antigo"})
	})
	return a, st
}

func enviaRelatorio(t *testing.T, a *App, rep report.Report) {
	t.Helper()
	body, _ := json.Marshal(rep)
	req := httptest.NewRequest("POST", "/api/agent/report", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tokRelatorio)
	w := httptest.NewRecorder()
	a.hReport(w, req)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
}

func TestSegurancaRelatoriosRepetidosNaoApagamOutros(t *testing.T) {
	a, st := appRelatorio(t, true)
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)

	now := time.Now().UTC()
	for r := 0; r < 40; r++ {
		rep := report.Report{}
		for i := 0; i < maxReportLogins; i++ {
			k := r*maxReportLogins + i
			rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-time.Duration(k) * time.Second), User: "x",
				IP: fmt.Sprintf("10.%d.%d.%d", k/65536, (k/256)%256, k%256), Method: "password"})
		}
		enviaRelatorio(t, a, rep)
	}
	st.View(func(d *Data) {
		var outroSSH, outroAlerta, s1 int
		for _, e := range d.Events {
			switch {
			case e.ServerID == "s2" && e.Kind == "ssh_login":
				outroSSH++
			case e.Detail == "alerta real antigo":
				outroAlerta++
			case e.ServerID == "s1":
				s1++
			}
		}
		if outroSSH != 1 || outroAlerta != 1 {
			t.Fatalf("relatórios de s1 apagaram o histórico de s2: ssh_login=%d alerta=%d", outroSSH, outroAlerta)
		}
		if s1 > maxServerEvents {
			t.Fatalf("s1 com %d eventos (cota %d)", s1, maxServerEvents)
		}
	})
	if n := strings.Count(logBuf.String(), "ALERTA [new_ip]"); n > maxNewIPNotify {
		t.Fatalf("%d notificações de IP novo (limite %d por janela)", n, maxNewIPNotify)
	}
}

func TestSegurancaRelatorioIPv6ComZona(t *testing.T) {
	a, st := appRelatorio(t, true)
	now := time.Now().UTC()
	rep := report.Report{}
	for i := 0; i < maxReportLogins; i++ {
		rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-time.Duration(i) * time.Second), User: "x",
			IP: fmt.Sprintf("fe80::1%%<img src=x onerror=alert(1)>%d%s", i, strings.Repeat("Z", 15000)), Method: "password"})
	}
	rep.Logins = append(rep.Logins, report.Login{Time: now, User: "y", IP: "fe80::2%eth0", Method: "password"})
	enviaRelatorio(t, a, rep)
	st.View(func(d *Data) {
		for _, ip := range d.server("s1").KnownIPs {
			if strings.Contains(ip, "%") || len(ip) > maxLoginIP {
				t.Fatalf("IP com zona/texto livre guardado: %.80q", ip)
			}
		}
		for _, e := range d.Events {
			if strings.Contains(e.IP, "%") || strings.Contains(e.Detail, "<img") {
				t.Fatalf("zona do IPv6 entrou no evento: %.80q / %.80q", e.IP, e.Detail)
			}
		}
		if k := d.server("s1").KnownIPs; len(k) != 1 || k[0] != "fe80::2" {
			t.Fatalf("KnownIPs = %v, esperava só fe80::2 (sem a zona)", k)
		}
	})
}

// uso normal continua igual: aprende no primeiro relatório, não duplica, normaliza ::ffff:.
func TestSegurancaRelatorioUsoNormal(t *testing.T) {
	a, st := appRelatorio(t, false)
	now := time.Now().UTC()
	l1 := report.Login{Time: now.Add(-time.Minute).Truncate(time.Second), User: "ubuntu", IP: "203.0.113.5", Method: "publickey"}
	enviaRelatorio(t, a, report.Report{Logins: []report.Login{l1}})
	l2 := report.Login{Time: now.Truncate(time.Second), User: "root", IP: "2001:db8::7", Method: "password"}
	l3 := report.Login{Time: now.Truncate(time.Second), User: "deploy", IP: "::ffff:203.0.113.5", Method: "publickey"}
	enviaRelatorio(t, a, report.Report{Logins: []report.Login{l1, l2, l3}})
	st.View(func(d *Data) {
		var ssh, novo, alertas int
		for _, e := range d.Events {
			if e.ServerID == "s1" && e.Kind == "ssh_login" {
				ssh++
				if e.NewIP {
					novo++
				}
			}
			if e.ServerID == "s1" && e.Kind == "alert" {
				alertas++
			}
		}
		if ssh != 3 || novo != 1 || alertas != 1 {
			t.Fatalf("ssh=%d novo=%d alertas=%d (esperado 3/1/1)", ssh, novo, alertas)
		}
	})
}
