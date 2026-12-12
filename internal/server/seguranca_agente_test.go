package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"sentinela/internal/report"
)

// Relatório gigante com IPs falsos não apaga o histórico, não incha KnownIPs e gera no
// máximo uma notificação de IP novo.
func TestSegurancaReportFlood(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	token := "tok-comprometido-0123456789abcdef0123456789abcdef"
	st.Update(func(d *Data) {
		d.Servers = []*Server{
			{ID: "s1", Name: "vitima", Host: "10.0.0.1", AgentTokenHash: sha256Hex(token), IPsLearned: true},
			{ID: "s2", Name: "outro", Host: "10.0.0.2"},
		}
		d.addEvent(Event{Kind: "admin", IP: "198.51.100.1", Detail: "Login no painel"})
		d.addEvent(Event{ServerID: "s2", Kind: "reveal", Detail: "Credencial revelada"})
		d.addEvent(Event{ServerID: "s2", Kind: "ssh_login", User: "root", IP: "203.0.113.9"})
	})
	var firstID int64
	st.View(func(d *Data) { firstID = d.Events[0].ID })

	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)

	send := func(rep report.Report) {
		t.Helper()
		body, _ := json.Marshal(rep)
		req := httptest.NewRequest("POST", "/api/agent/report", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		a.hReport(w, req)
		if w.Code != 200 {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
	}

	now := time.Now().UTC()
	rep := report.Report{}
	for i := 0; i < 3000; i++ { // não é IP: ignorado
		rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-time.Minute), User: "x", IP: fmt.Sprintf("nao-e-ip-%d", i), Method: "password"})
	}
	for i := 0; i < 3000; i++ { // antigo demais: ignorado
		rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-48 * time.Hour), User: "x", IP: fmt.Sprintf("10.9.%d.%d", i/256, i%256), Method: "password"})
	}
	for i := 0; i < 3000; i++ { // válidos, mas só os últimos maxReportLogins contam
		rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-time.Duration(3000-i) * time.Second), User: strings.Repeat("u", 500), IP: fmt.Sprintf("10.8.%d.%d", i/256, i%256), Method: "password"})
	}
	send(rep)
	// Relatórios seguidos com IPs novos: KnownIPs para no limite.
	for r := 0; r < 8; r++ {
		rep := report.Report{}
		for i := 0; i < maxReportLogins; i++ {
			rep.Logins = append(rep.Logins, report.Login{Time: now.Add(-time.Duration(i) * time.Second), User: "y", IP: fmt.Sprintf("172.16.%d.%d", r, i), Method: "key"})
		}
		send(rep)
	}

	var oldSurvive, sshFake, alerts, knownIPs, longUser int
	st.View(func(d *Data) {
		for _, e := range d.Events {
			if e.ID <= firstID+2 {
				oldSurvive++
			}
			if e.Kind == "alert" {
				alerts++
			}
			if e.Kind == "ssh_login" && e.ServerID == "s1" {
				sshFake++
				if len(e.User) > maxLoginUser {
					longUser++
				}
				if strings.HasPrefix(e.IP, "nao-e-ip") {
					t.Errorf("IP inválido aceito: %q", e.IP)
				}
				if e.Time.Before(now.Add(-maxLoginAge)) {
					t.Errorf("login antigo aceito: %v", e.Time)
				}
			}
		}
		knownIPs = len(d.server("s1").KnownIPs)
	})
	notifs := strings.Count(logBuf.String(), "ALERTA [new_ip]")
	t.Logf("antigos=%d ssh_login=%d alertas=%d notificações=%d KnownIPs=%d", oldSurvive, sshFake, alerts, notifs, knownIPs)
	if oldSurvive != 3 {
		t.Fatalf("histórico antigo foi apagado: sobreviveram %d de 3", oldSurvive)
	}
	// 9 relatórios de maxReportLogins passam da cota do servidor: ficam os mais novos
	if sshFake+alerts != maxServerEvents {
		t.Fatalf("eventos de s1 = %d, esperava a cota %d", sshFake+alerts, maxServerEvents)
	}
	if longUser != 0 {
		t.Fatalf("%d usuários acima de %d bytes", longUser, maxLoginUser)
	}
	if knownIPs > maxKnownIPs {
		t.Fatalf("KnownIPs = %d (limite %d)", knownIPs, maxKnownIPs)
	}
	// os alertas mais antigos de s1 podem ter saído pela cota do servidor
	if notifs != 9 || alerts == 0 || alerts > 9 {
		t.Fatalf("esperava 1 alerta/notificação de IP novo por relatório (9): alertas=%d notificações=%d", alerts, notifs)
	}
	if !strings.Contains(logBuf.String(), fmt.Sprintf("e mais %d", maxReportLogins-maxNewIPListed)) {
		t.Fatal("notificação agregada sem o \"e mais N\"")
	}
}

type segCountReader struct {
	r io.Reader
	n int64
}

func (c *segCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Token falso é recusado sem ler o corpo e sem marcar o store para regravar; o servidor
// HTTP tem ReadTimeout e IdleTimeout.
func TestSegurancaAgentEndpointDoS(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st}
	st.Update(func(d *Data) {
		d.Servers = []*Server{{ID: "x", Name: "x", AgentTokenHash: sha256Hex(strings.Repeat("a", 40))}}
	})
	st.Flush()

	var b bytes.Buffer
	b.WriteString(`{"logins":[`)
	for i := 0; b.Len() < 4<<20-200; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"user":"root","ip":"1.2.3.4","method":"password"}`)
	}
	b.WriteString(`]}`)
	cr := &segCountReader{r: bytes.NewReader(b.Bytes())}
	req := httptest.NewRequest("POST", "/api/agent/report", cr)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("z", 40)) // token errado
	w := httptest.NewRecorder()
	a.hReport(w, req)
	st.mu.Lock()
	dirty := st.dirty
	st.mu.Unlock()
	if w.Code != 401 {
		t.Fatalf("esperava 401, veio %d", w.Code)
	}
	if cr.n != 0 {
		t.Fatalf("corpo lido antes de conferir o token: %d bytes", cr.n)
	}
	if dirty {
		t.Fatal("token errado marcou o store para regravar")
	}

	// UpdateIf sem mudança não marca dirty; com mudança, marca.
	st.UpdateIf(func(*Data) bool { return false })
	st.mu.Lock()
	dirty = st.dirty
	st.mu.Unlock()
	if dirty {
		t.Fatal("UpdateIf sem mudança marcou dirty")
	}

	src, err := os.ReadFile("../../cmd/server/main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ReadHeaderTimeout:", "ReadTimeout:", "IdleTimeout:"} {
		if !bytes.Contains(src, []byte(k)) {
			t.Fatalf("main.go sem %s", k)
		}
	}
}

// O websocket do terminal continua vivo além do ReadTimeout: wsUpgrade zera os prazos.
func TestSegurancaWebsocketSobreviveReadTimeout(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wsUpgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		op, msg, err := c.Read()
		if err == nil {
			c.Write(op, msg)
		}
	}))
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Config.IdleTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade falhou: %v %v", resp, err)
	}
	time.Sleep(600 * time.Millisecond) // passa do ReadTimeout e do IdleTimeout
	mask := [4]byte{1, 2, 3, 4}
	p := []byte("oi")
	frame := []byte{0x81, 0x80 | byte(len(p)), mask[0], mask[1], mask[2], mask[3]}
	for i := range p {
		frame = append(frame, p[i]^mask[i%4])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	h := make([]byte, 4)
	if _, err := io.ReadFull(br, h); err != nil {
		t.Fatalf("websocket caiu após o ReadTimeout: %v", err)
	}
	if string(h[2:]) != "oi" {
		t.Fatalf("eco inesperado: %q", h)
	}
}
