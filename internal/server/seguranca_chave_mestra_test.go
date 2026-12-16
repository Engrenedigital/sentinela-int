package server

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestSegurancaChaveMestraNaoENascidaNoVolume(t *testing.T) {
	t.Setenv("SENTINELA_MASTER_KEY", "")
	dir := t.TempDir()
	if _, err := MasterKeyFromEnv(dir); err == nil {
		t.Fatal("sem a variável e sem arquivo deveria falhar")
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); !os.IsNotExist(err) {
		t.Fatal("não pode criar master.key na pasta de dados")
	}
	// instalação antiga: o arquivo que já existe continua abrindo o cofre
	want := base64.StdEncoding.EncodeToString(make([]byte, 32))
	os.WriteFile(filepath.Join(dir, "master.key"), []byte(want+"\n"), 0o600)
	if k, err := MasterKeyFromEnv(dir); err != nil || len(k) != 32 {
		t.Fatalf("arquivo existente: %v", err)
	}
}
