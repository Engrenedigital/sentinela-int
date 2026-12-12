package server

import "testing"

// Regressão #10: chaves que fazem o compose ler arquivos do servidor são recusadas a partir do
// YAML interpretado, não do texto (aspas, escape, chave explícita, profundidade, tags).
func TestSegurancaComposeChavesQueLeemArquivos(t *testing.T) {
	s := &Server{}
	recusar := map[string]string{
		"sem aspas":         "include:\n  - /etc/x.yml\n",
		"aspas duplas":      "\"include\":\n  - /etc/qa/other.yml\nservices:\n  a:\n    image: nginx\n",
		"aspas simples":     "'include':\n  - /etc/qa/other.yml\nservices:\n  a:\n    image: nginx\n",
		"env_file aspas":    "services:\n  a:\n    image: nginx\n    \"env_file\": /root/.ssh/id_rsa\n",
		"label_file aspas":  "services:\n  a:\n    image: nginx\n    \"label_file\": /etc/shadow\n",
		"extends aspas":     "services:\n  a:\n    image: nginx\n    \"extends\": {file: /etc/qa/x.yml, service: b}\n",
		"escape \\x6c":      "\"inc\\x6cude\":\n  - /etc/qa/other.yml\nservices:\n  a:\n    image: nginx\n",
		"chave explícita":   "? include # c\n: - /etc/qa/other.yml\nservices:\n  a:\n    image: nginx\n",
		"fluxo":             "services: {a: {image: nginx, env_file: /etc/shadow}}\n",
		"profundo":          "x-a:\n  b:\n    - c:\n        d:\n          include: /etc/x.yml\n",
		"tag binária":       "services:\n  a:\n    image: nginx\n    !!binary ZW52X2ZpbGU=: /etc/shadow\n",
		"tag própria":       "services:\n  a:\n    image: nginx\n    !qa env_file: /etc/shadow\n",
		"alias como chave":  "x-k: &k env_file\nservices:\n  a:\n    image: nginx\n    *k : /etc/shadow\n",
		"âncora + merge":    "x-base: &b {env_file: /etc/shadow}\nservices:\n  a:\n    <<: *b\n    image: nginx\n",
		"segundo documento": "services:\n  a:\n    image: nginx\n---\ninclude: [/etc/x.yml]\n",
		"YAML inválido":     "services:\n  a: [\n",
	}
	for nome, y := range recusar {
		if validStack(s, stackReq{Name: "qa", Mode: "compose", YAML: y}) == "" {
			t.Errorf("%s: deveria ser recusado", nome)
		}
	}
	aceitar := map[string]string{
		"simples":             "services:\n  a:\n    image: nginx\n    environment:\n      A: \"1\"\n",
		"valor com o nome":    "services:\n  a:\n    image: nginx\n    command: [\"sh\", \"-c\", \"echo env_file: include:\"]\n",
		"merge comum":         "x-base: &b {restart: always}\nservices:\n  a:\n    <<: *b\n    image: nginx\n",
		"rótulos com números": "services:\n  a:\n    image: nginx\n    sysctls:\n      net.core.somaxconn: 1024\n",
	}
	for nome, y := range aceitar {
		if msg := validStack(s, stackReq{Name: "qa", Mode: "compose", YAML: y}); msg != "" {
			t.Errorf("%s: deveria ser aceito, veio %q", nome, msg)
		}
	}
}
