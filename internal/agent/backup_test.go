package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"sentinela/internal/report"
)

func itemJSON(nome string) string {
	return `{"nome":"` + nome + `","ultimo_ok":"2026-01-02T03:04:05Z","validade_h":26,"tamanho":123,"problema":""}`
}

func estado(items ...string) string {
	return `{"gerado_em":"2026-01-02T04:00:00Z","itens":[` + strings.Join(items, ",") + `]}`
}

func leArquivo(t *testing.T, conteudo string) *report.Backup {
	t.Helper()
	p := filepath.Join(t.TempDir(), "estado.json")
	if err := os.WriteFile(p, []byte(conteudo), 0o600); err != nil {
		t.Fatal(err)
	}
	return readBackup(p)
}

func TestBackupArquivoBom(t *testing.T) {
	b := leArquivo(t, estado(itemJSON("bancos"), `{"nome":"a.b_c-1","ultimo_ok":null,"validade_h":720,"tamanho":0,"problema":"falhou"}`,
		`{"nome":"`+strings.Repeat("x", 40)+`","ultimo_ok":"","validade_h":1,"tamanho":1,"problema":"pequena"}`))
	if b.State != report.BackupOK || len(b.Items) != 3 {
		t.Fatalf("%+v", b)
	}
	if b.Items[0].LastOK == nil || b.Items[1].LastOK != nil || b.Items[2].LastOK != nil || b.Items[1].Problem != "falhou" {
		t.Fatalf("itens: %+v", b.Items)
	}
}

func TestBackupLimites(t *testing.T) {
	troca := func(de, para string) string { return estado(strings.Replace(itemJSON("bancos"), de, para, 1)) }
	var muitos, cheio []string
	for i := 0; i < 33; i++ {
		muitos = append(muitos, itemJSON(fmt.Sprintf("i%d", i)))
	}
	cheio = muitos[:32]
	if b := leArquivo(t, estado(cheio...)); b.State != report.BackupOK {
		t.Fatalf("32 itens são permitidos: %+v", b)
	}
	for nome, c := range map[string]struct{ conteudo, motivo string }{
		"33 itens":         {estado(muitos...), report.BackupTooMany},
		"nome com barra":   {troca("bancos", "a/b"), report.BackupBadName},
		"nome maiúsculo":   {troca("bancos", "Bancos"), report.BackupBadName},
		"nome começa em -": {troca("bancos", "-x"), report.BackupBadName},
		"nome longo":       {troca("bancos", strings.Repeat("a", 41)), report.BackupBadName},
		"nome vazio":       {troca("bancos", ""), report.BackupBadName},
		"nome com \\n":     {troca("bancos", `a\n`), report.BackupBadName},
		"nome repetido":    {estado(itemJSON("x"), itemJSON("x")), report.BackupBadName},
		"validade 0":       {troca(`"validade_h":26`, `"validade_h":0`), report.BackupBadValid},
		"validade 721":     {troca(`"validade_h":26`, `"validade_h":721`), report.BackupBadValid},
		"validade texto":   {troca(`"validade_h":26`, `"validade_h":"26"`), report.BackupBadFormat},
		"tamanho negativo": {troca(`"tamanho":123`, `"tamanho":-1`), report.BackupBadSize},
		"problema outro":   {troca(`"problema":""`, `"problema":"segredo-do-arquivo"`), report.BackupBadProblem},
		"data ruim":        {troca("2026-01-02T03:04:05Z", "ontem"), report.BackupBadDate},
		"ano absurdo":      {troca("2026-01-02T03:04:05Z", "0000-01-01T00:00:00+01:00"), report.BackupBadDate},
		"sem gerado_em":    {`{"itens":[]}`, report.BackupBadDate},
		"sem itens":        {`{"gerado_em":"2026-01-02T04:00:00Z"}`, report.BackupBadFormat},
		"não é JSON":       {"segredo-do-arquivo", report.BackupBadFormat},
		"lixo depois":      {estado() + "x", report.BackupBadFormat},
		"vazio":            {"", report.BackupBadFormat},
		"enorme":           {estado() + strings.Repeat(" ", report.MaxBackupBytes), report.BackupTooBig},
	} {
		b := leArquivo(t, c.conteudo)
		if b.State != report.BackupUnreadable || b.Reason != c.motivo || len(b.Items) != 0 {
			t.Errorf("%s: %+v, esperado motivo %q", nome, b, c.motivo)
		}
		if raw, _ := json.Marshal(b); strings.Contains(string(raw), "segredo") {
			t.Errorf("%s: conteúdo do arquivo vazou: %s", nome, raw)
		}
	}
	justo := estado() + strings.Repeat(" ", report.MaxBackupBytes-len(estado()))
	if b := leArquivo(t, justo); b.State != report.BackupOK {
		t.Fatalf("64 KiB exatos são permitidos: %+v", b)
	}
}

func TestBackupArquivosEstranhos(t *testing.T) {
	dir := t.TempDir()
	if b := readBackup(filepath.Join(dir, "nao-existe")); b.State != report.BackupAbsent {
		t.Fatalf("ausente: %+v", b)
	}
	alvo := filepath.Join(dir, "alvo.json")
	os.WriteFile(alvo, []byte(estado()), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(alvo, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo, dir, "/dev/null", "/dev/zero"} {
		done := make(chan *report.Backup, 1)
		go func() { done <- readBackup(p) }()
		select {
		case b := <-done:
			if b.State != report.BackupUnreadable || b.Reason != report.BackupNotRegular {
				t.Errorf("%s: %+v", p, b)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s travou a leitura", p)
		}
	}
}
