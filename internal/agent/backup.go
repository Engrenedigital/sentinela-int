package agent

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"

	"sentinela/internal/report"
)

// Único arquivo lido sobre o backup; o caminho é fixo de propósito (sem configuração).
const backupStatePath = "/var/lib/estado-backup/estado.json"

// readBackup lê o arquivo como dado não confiável: só arquivo comum (sem seguir link, sem
// travar em FIFO), com tamanho limitado. Nada é executado e nada do conteúdo vai no motivo.
func readBackup(path string) *report.Backup {
	// Confere antes de abrir (abrir um dispositivo já pode ter efeito) e de novo depois
	// (o arquivo pode ter sido trocado nesse meio tempo).
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &report.Backup{State: report.BackupAbsent}
	}
	if err != nil {
		return report.Unreadable(report.BackupNoAccess)
	}
	if !fi.Mode().IsRegular() {
		return report.Unreadable(report.BackupNotRegular)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return report.Unreadable(report.BackupNoAccess)
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return report.Unreadable(report.BackupNotRegular)
	}
	raw, err := io.ReadAll(io.LimitReader(f, report.MaxBackupBytes+1))
	if err != nil {
		return report.Unreadable(report.BackupNoAccess)
	}
	if len(raw) > report.MaxBackupBytes {
		return report.Unreadable(report.BackupTooBig)
	}
	return parseBackup(raw)
}

func parseBackup(raw []byte) *report.Backup {
	var in struct {
		GeneratedAt string `json:"gerado_em"`
		Items       *[]struct {
			Name    string `json:"nome"`
			LastOK  string `json:"ultimo_ok"` // vazio ou null = nunca houve cópia boa
			ValidH  int    `json:"validade_h"`
			Size    int64  `json:"tamanho"`
			Problem string `json:"problema"`
		} `json:"itens"`
	}
	if json.Unmarshal(raw, &in) != nil || in.Items == nil {
		return report.Unreadable(report.BackupBadFormat)
	}
	gen, err := time.Parse(time.RFC3339, in.GeneratedAt)
	if err != nil {
		return report.Unreadable(report.BackupBadDate)
	}
	b := &report.Backup{State: report.BackupOK, GeneratedAt: &gen}
	for _, it := range *in.Items {
		item := report.BackupItem{Name: it.Name, ValidH: it.ValidH, Size: it.Size, Problem: it.Problem}
		if it.LastOK != "" {
			t, err := time.Parse(time.RFC3339, it.LastOK)
			if err != nil {
				return report.Unreadable(report.BackupBadDate)
			}
			item.LastOK = &t
		}
		b.Items = append(b.Items, item)
	}
	return b.Clean()
}
