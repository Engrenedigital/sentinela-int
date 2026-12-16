package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSegurancaChavePropriaRevogaADoPainel(t *testing.T) {
	home := t.TempDir()
	f := filepath.Join(home, ".ssh", "authorized_keys")
	os.MkdirAll(filepath.Dir(f), 0o700)
	os.WriteFile(f, []byte("ssh-ed25519 AAAAdono dono@pc\n"+
		"ssh-ed25519 AAAApainel comentario-trocado\n"+
		"ssh-ed25519 AAAAvelha sentinela-abc\n"+
		"ssh-ed25519 AAAAoutro sentinela-def\n"), 0o600)
	cmd := exec.Command("sh", "-c", ownKeyScript("ssh-ed25519 AAAAnova sentinela-abc", "sentinela-abc", "ssh-ed25519 AAAApainel sentinela-painel"))
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SENTINELA_OK") {
		t.Fatalf("%v %s", err, out)
	}
	got, _ := os.ReadFile(f)
	want := "ssh-ed25519 AAAAdono dono@pc\nssh-ed25519 AAAAoutro sentinela-def\nssh-ed25519 AAAAnova sentinela-abc\n"
	if string(got) != want {
		t.Fatalf("authorized_keys:\n%s", got)
	}
}
