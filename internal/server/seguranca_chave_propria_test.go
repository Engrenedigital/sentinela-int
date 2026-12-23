package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSegurancaChavePropriaRevogaADoPainel(t *testing.T) {
	antes := "ssh-ed25519 AAAAdono dono@pc\n" +
		"ssh-ed25519 AAAApainel comentario-trocado\n" +
		"ssh-ed25519 AAAAvelha sentinela-abc\n" +
		"ssh-ed25519 AAAAoutro sentinela-def\n"
	for _, caso := range []struct{ revoke, want string }{
		{"ssh-ed25519 AAAApainel sentinela-painel", "ssh-ed25519 AAAAdono dono@pc\nssh-ed25519 AAAAoutro sentinela-def\nssh-ed25519 AAAAnova sentinela-abc\n"},
		{"", "ssh-ed25519 AAAAdono dono@pc\nssh-ed25519 AAAApainel comentario-trocado\nssh-ed25519 AAAAoutro sentinela-def\nssh-ed25519 AAAAnova sentinela-abc\n"},
	} {
		home := t.TempDir()
		f := filepath.Join(home, ".ssh", "authorized_keys")
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, []byte(antes), 0o600)
		cmd := exec.Command("sh", "-c", ownKeyScript("ssh-ed25519 AAAAnova sentinela-abc", "sentinela-abc", caso.revoke))
		cmd.Env = append(os.Environ(), "HOME="+home)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "SENTINELA_OK") {
			t.Fatalf("%v %s", err, out)
		}
		if got, _ := os.ReadFile(f); string(got) != caso.want {
			t.Fatalf("revoke=%q authorized_keys:\n%s", caso.revoke, got)
		}
	}
}

func TestAuthorizedKeysPaths(t *testing.T) {
	got, ok := authorizedKeysPaths(".ssh/authorized_keys /etc/ssh/keys/%u %h/k-%U a%%b", "ana", "/home/ana", "1000")
	want := []string{"/home/ana/.ssh/authorized_keys", "/etc/ssh/keys/ana", "/home/ana/k-1000", "/home/ana/a%b"}
	if !ok || !slices.Equal(got, want) {
		t.Fatalf("%v %q", ok, got)
	}
	if got, ok := authorizedKeysPaths("none", "ana", "/home/ana", "1"); !ok || len(got) != 0 {
		t.Fatalf("none: %v %q", ok, got)
	}
	for _, ruim := range []string{"/k/%x", "/k/%", "/k/a'b"} {
		if _, ok := authorizedKeysPaths(ruim, "ana", "/home/ana", "1"); ok {
			t.Errorf("%q deveria ser recusado", ruim)
		}
	}
}

// sshShell é um SSH em 127.0.0.1 que executa os comandos de verdade com HOME=home. Aceita senha
// e, por chave pública, o que estiver em algum dos arquivos `aceita` (relativos a home).
// `sshd` e `id` são falsos: o primeiro imprime home/sshd-T.txt, o segundo se diz root.
func sshShell(t *testing.T, home string, aceita ...string) (port int, hostKey string) {
	t.Helper()
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "sshd"), []byte("#!/bin/sh\nexec cat \"$HOME/sshd-T.txt\"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			want := []byte(base64.StdEncoding.EncodeToString(k.Marshal()))
			for _, f := range aceita {
				if b, _ := os.ReadFile(filepath.Join(home, f)); bytes.Contains(b, want) {
					return nil, nil
				}
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hs)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	run := func(ch ssh.Channel, comando string) {
		defer ch.Close()
		cmd := exec.Command("sh", "-c", comando)
		cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+bin+":"+os.Getenv("PATH"), "SSH_CONNECTION=127.0.0.1 1111 127.0.0.1 22")
		cmd.Stdout, cmd.Stderr = ch, ch
		in, _ := cmd.StdinPipe()
		status := make([]byte, 4)
		if err := cmd.Start(); err == nil {
			go func() { io.Copy(in, ch); in.Close() }()
			if cmd.Wait() != nil {
				binary.BigEndian.PutUint32(status, 1)
			}
		}
		ch.SendRequest("exit-status", false, status)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rq, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range rq {
							var m struct{ Command string }
							ok := r.Type == "exec" && ssh.Unmarshal(r.Payload, &m) == nil
							r.Reply(ok, nil)
							if ok {
								go run(ch, m.Command)
							}
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, base64.StdEncoding.EncodeToString(hs.PublicKey().Marshal())
}

func TestSegurancaGerarChaveRevogacao(t *testing.T) {
	const padrao = "authorizedkeysfile .ssh/authorized_keys .ssh/outra\nauthorizedkeyscommand none\n"
	const principal, outra, escondida = ".ssh/authorized_keys", ".ssh/outra", ".ssh/escondida"
	casos := []struct {
		nome, corpo, sshdT string
		extra              string // arquivo onde a chave geral também está
		ilegivel           bool   // .ssh/outra vira pasta: o grep falha
		cadastroIrmao      bool
		status             int
		estado             string
		sobrou             bool // a chave geral continua no authorized_keys
	}{
		{nome: "padrão mantém", corpo: "", sshdT: padrao, status: 200, estado: "kept", sobrou: true},
		{nome: "opção desmarcada", corpo: `{"revoke_panel_key":false}`, sshdT: padrao, status: 200, estado: "kept", sobrou: true},
		{nome: "revoga", corpo: `{"revoke_panel_key":true}`, sshdT: padrao, status: 200, estado: "removed"},
		{nome: "está em outro arquivo", corpo: `{"revoke_panel_key":true}`, sshdT: padrao, extra: outra, status: 200, estado: "still"},
		{nome: "só no arquivo configurado", corpo: `{"revoke_panel_key":true}`, sshdT: "authorizedkeysfile .ssh/authorized_keys %h/.ssh/extra\n", extra: ".ssh/extra", status: 200, estado: "still"},
		{nome: "login ainda entra", corpo: `{"revoke_panel_key":true}`, sshdT: padrao, extra: escondida, status: 200, estado: "still"},
		{nome: "sshd -T falha", corpo: `{"revoke_panel_key":true}`, status: 200, estado: "unconfirmed"},
		{nome: "arquivo ilegível", corpo: `{"revoke_panel_key":true}`, sshdT: padrao, ilegivel: true, status: 200, estado: "unconfirmed"},
		{nome: "AuthorizedKeysCommand", corpo: `{"revoke_panel_key":true}`, sshdT: "authorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand /usr/bin/chaves\n", status: 200, estado: "unconfirmed"},
		{nome: "cadastro irmão barra", corpo: `{"revoke_panel_key":true}`, sshdT: padrao, cadastroIrmao: true, status: 409, sobrou: true},
		{nome: "cadastro irmão confirmado", corpo: `{"revoke_panel_key":true,"confirm_shared":true}`, sshdT: padrao, cadastroIrmao: true, status: 200, estado: "removed"},
	}
	for _, caso := range casos {
		t.Run(caso.nome, func(t *testing.T) {
			a, h := appSessao(t, t.TempDir())
			if err := a.loadPanelKey(); err != nil {
				t.Fatal(err)
			}
			home := t.TempDir()
			os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
			geral := strings.Fields(a.panelPub)[1]
			os.WriteFile(filepath.Join(home, principal), []byte(a.panelPub+"\n"), 0o600)
			if caso.extra != "" {
				os.WriteFile(filepath.Join(home, caso.extra), []byte(a.panelPub+"\n"), 0o600)
			}
			if caso.ilegivel {
				os.Mkdir(filepath.Join(home, outra), 0o700)
			}
			if caso.sshdT != "" {
				os.WriteFile(filepath.Join(home, "sshd-T.txt"), []byte(caso.sshdT), 0o600)
			}
			port, hk := sshShell(t, home, principal, outra, escondida)
			s := &Server{ID: "abc", Name: "x", Host: "127.0.0.1", Port: port, User: "root", AuthType: "password", HostKey: hk}
			s.PasswordEnc = a.vault.Seal("pw", "abc:password")
			a.store.UpdateNow(func(d *Data) {
				d.Servers = append(d.Servers, s)
				if caso.cadastroIrmao {
					d.Servers = append(d.Servers, &Server{ID: "def", Name: "irmao", Host: "127.0.0.1", User: "root", AuthType: "panel_key"})
				}
			})

			w := reqSessao(h, "POST", "/api/servers/abc/genkey", a.sess.create(), caso.corpo)
			var resp struct {
				PanelKey string `json:"panel_key"`
				Warning  string `json:"warning"`
			}
			json.Unmarshal(w.Body.Bytes(), &resp)
			if w.Code != caso.status || resp.PanelKey != caso.estado {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			arq, _ := os.ReadFile(filepath.Join(home, principal))
			if strings.Contains(string(arq), geral) != caso.sobrou {
				t.Fatalf("chave geral no authorized_keys, esperado %v:\n%s", caso.sobrou, arq)
			}
			if novo := strings.Contains(string(arq), " sentinela-abc"); novo != (caso.status == 200) {
				t.Fatalf("chave nova gravada=%v:\n%s", novo, arq)
			}
			if caso.extra != "" {
				if b, _ := os.ReadFile(filepath.Join(home, caso.extra)); !strings.Contains(string(b), geral) {
					t.Fatal("o painel editou um arquivo que não é o authorized_keys")
				}
			}
			if (resp.Warning != "") != (caso.estado == "still" || caso.estado == "unconfirmed") {
				t.Fatalf("aviso: %q", resp.Warning)
			}
		})
	}
}
