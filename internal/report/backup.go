package report

import (
	"encoding/json"
	"regexp"
	"time"
)

// Estados da leitura do arquivo de backup pelo agente.
const (
	BackupOK         = "ok"
	BackupAbsent     = "ausente"
	BackupUnreadable = "ilegivel"
)

// Motivos de "ilegivel": textos fixos, escritos por nós. Nada do arquivo entra neles.
const (
	BackupNotRegular = "não é um arquivo comum"
	BackupNoAccess   = "não foi possível ler"
	BackupTooBig     = "arquivo maior que 64 KiB"
	BackupBadFormat  = "formato inválido"
	BackupBadDate    = "data inválida"
	BackupTooMany    = "mais de 32 itens"
	BackupBadName    = "nome de item inválido ou repetido"
	BackupBadValid   = "validade fora de 1 a 720 horas"
	BackupBadSize    = "tamanho negativo"
	BackupBadProblem = "problema desconhecido"
)

const (
	MaxBackupItems = 32
	MaxBackupBytes = 64 << 10
)

var (
	reBackupName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)
	backupReasons = map[string]bool{BackupNotRegular: true, BackupNoAccess: true, BackupTooBig: true, BackupBadFormat: true,
		BackupBadDate: true, BackupTooMany: true, BackupBadName: true, BackupBadValid: true, BackupBadSize: true, BackupBadProblem: true}
)

// Backup: o que o agente leu do arquivo de estado do backup (agente 0.6.0+).
type Backup struct {
	State       string       `json:"estado"` // ok, ausente ou ilegivel
	Reason      string       `json:"motivo,omitempty"`
	GeneratedAt *time.Time   `json:"gerado_em,omitempty"`
	Items       []BackupItem `json:"itens,omitempty"`
}

type BackupItem struct {
	Name    string     `json:"nome"`
	LastOK  *time.Time `json:"ultimo_ok,omitempty"` // nil = nunca houve cópia boa
	ValidH  int        `json:"validade_h"`
	Size    int64      `json:"tamanho"`
	Problem string     `json:"problema,omitempty"` // "", "falhou" ou "pequena"
}

// UnmarshalJSON não falha: um campo de tipo errado vira "ilegivel" sem derrubar o relatório.
func (b *Backup) UnmarshalJSON(data []byte) error {
	type plain Backup
	var p plain
	if json.Unmarshal(data, &p) != nil {
		*b = *Unreadable(BackupBadFormat)
		return nil
	}
	*b = Backup(p)
	return nil
}

func Unreadable(reason string) *Backup { return &Backup{State: BackupUnreadable, Reason: reason} }

// plausible: datas fora desta faixa não são de um backup (e anos absurdos nem voltam para JSON).
func plausible(t time.Time) bool { y := t.UTC().Year(); return y >= 2000 && y < 9999 }

// Clean aplica os limites e devolve uma cópia só com o que passou. Vale no agente e de novo
// no painel, que não confia no que chega: qualquer violação vira "ilegivel".
func (b *Backup) Clean() *Backup {
	switch b.State {
	case BackupAbsent:
		return &Backup{State: BackupAbsent}
	case BackupUnreadable:
		if backupReasons[b.Reason] {
			return Unreadable(b.Reason)
		}
		return Unreadable(BackupBadFormat)
	case BackupOK:
	default:
		return Unreadable(BackupBadFormat)
	}
	if b.GeneratedAt == nil || !plausible(*b.GeneratedAt) {
		return Unreadable(BackupBadDate)
	}
	if len(b.Items) > MaxBackupItems {
		return Unreadable(BackupTooMany)
	}
	gen := b.GeneratedAt.UTC()
	out := &Backup{State: BackupOK, GeneratedAt: &gen}
	seen := map[string]bool{}
	for _, it := range b.Items {
		switch {
		case !reBackupName.MatchString(it.Name) || seen[it.Name]:
			return Unreadable(BackupBadName)
		case it.ValidH < 1 || it.ValidH > 720:
			return Unreadable(BackupBadValid)
		case it.Size < 0:
			return Unreadable(BackupBadSize)
		case it.Problem != "" && it.Problem != "falhou" && it.Problem != "pequena":
			return Unreadable(BackupBadProblem)
		case it.LastOK != nil && !plausible(*it.LastOK):
			return Unreadable(BackupBadDate)
		}
		if it.LastOK != nil {
			t := it.LastOK.UTC()
			it.LastOK = &t
		}
		seen[it.Name] = true
		out.Items = append(out.Items, it)
	}
	return out
}
