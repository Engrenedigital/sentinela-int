package web

import (
	"strings"
	"testing"
)

// Guarda de texto (não desenha a tela): a tabela da aba Backup tem quatro colunas e precisa
// ficar fora das regras das tabelas "rótulo: valor" dos modais, que a espremiam no
// computador (th com 34%) e separavam cabeçalho e valor no celular (tudo em bloco).
func TestAbaBackupForaDasRegrasDeDuasColunas(t *testing.T) {
	js, _ := Files.ReadFile("static/app.js")
	css, _ := Files.ReadFile("static/style.css")
	if !strings.Contains(string(js), "h('table', { class: 'bkp' }") {
		t.Fatal("a tabela do backup perdeu a classe bkp")
	}
	if !strings.Contains(string(css), ".modal table.bkp th { width: auto; }") {
		t.Fatal("o th do backup voltou a ter a largura de duas colunas")
	}
	for _, linha := range strings.Split(string(css), "\n") {
		if strings.Contains(linha, ".modal table:not(.upd)") && strings.Count(linha, ":not(.upd)") != strings.Count(linha, ":not(.upd):not(.bkp)") {
			t.Fatalf("regra de celular alcança a tabela do backup: %s", linha)
		}
	}
}
