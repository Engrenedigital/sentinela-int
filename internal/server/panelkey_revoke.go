package server

// Revogação da chave geral do painel num servidor: só se diz "removida" quando dá para provar.

import (
	"errors"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	panelKeyKept        = "kept"        // ninguém pediu para revogar
	panelKeyRemoved     = "removed"     // conferido: não entra mais
	panelKeyStill       = "still"       // ainda autorizada
	panelKeyUnconfirmed = "unconfirmed" // não deu para saber
)

// panelKeySharers lista os outros cadastros que entram pela mesma conta com a chave geral:
// mesmo usuário e mesmo host (ou mesma host key, se o endereço for outro).
func (a *App) panelKeySharers(s Server) (names []string) {
	a.store.View(func(d *Data) {
		for _, o := range d.Servers {
			if o.ID != s.ID && o.AuthType == "panel_key" && o.User == s.User &&
				(strings.EqualFold(o.Host, s.Host) || (s.HostKey != "" && o.HostKey == s.HostKey)) {
				names = append(names, o.Name)
			}
		}
	})
	return names
}

const sshdKeysScript = `command -v sshd >/dev/null 2>&1 || PATH=$PATH:/usr/sbin:/sbin
out=$(sshd -T -C 'user={{USER}},host=sentinela,addr={{IP}},lport={{PORT}}' 2>/dev/null) || { echo "SENTINELA_ERR:sshd -T falhou"; exit 1; }
printf '%s\n' "$out" | grep -i -e '^authorizedkeysfile ' -e '^authorizedkeyscommand '
echo SENTINELA_OK
`

// authorizedKeysPaths expande o valor de AuthorizedKeysFile (%h, %u, %U, %% e caminhos
// relativos à home). ok=false quando há algo que não sabemos expandir.
func authorizedKeysPaths(value, user, home, uid string) (paths []string, ok bool) {
	for _, f := range strings.Fields(value) {
		if f == "none" {
			continue
		}
		var b strings.Builder
		for i := 0; i < len(f); i++ {
			if f[i] != '%' {
				b.WriteByte(f[i])
				continue
			}
			if i++; i == len(f) {
				return nil, false
			}
			switch f[i] {
			case '%':
				b.WriteByte('%')
			case 'h':
				b.WriteString(home)
			case 'u':
				b.WriteString(user)
			case 'U':
				b.WriteString(uid)
			default:
				return nil, false
			}
		}
		p := b.String()
		if !path.IsAbs(p) {
			p = path.Join(home, p)
		}
		if strings.ContainsAny(p, "'\n") {
			return nil, false
		}
		paths = append(paths, p)
	}
	return paths, true
}

// checkPanelKeyRevoked confere se a chave geral ainda entra neste servidor: lê a configuração
// efetiva do sshd, procura a chave em todos os AuthorizedKeysFile e tenta o login com ela.
// Não edita arquivo nenhum. cp são os dados da conexão que acabou de funcionar.
func (a *App) checkPanelKeyRevoked(c *ssh.Client, cp connParams, pr probe) (state, reason string) {
	// Primeiro a prova direta: se o login com ela entra, não há o que discutir.
	test := connParams{Host: cp.Host, Port: cp.Port, User: cp.User, AuthType: "panel_key", HostKey: cp.HostKey}
	pc, _, loginErr := a.dial(test)
	if loginErr == nil {
		pc.Close()
		return panelKeyStill, "o login com ela ainda funciona"
	}
	found, why := a.findPanelKey(c, cp, pr)
	if found != "" {
		return panelKeyStill, "a linha está em " + found + "; o painel só edita o ~/.ssh/authorized_keys"
	}
	if why != "" {
		return panelKeyUnconfirmed, why
	}
	if !errors.Is(loginErr, errAuthRefused) {
		return panelKeyUnconfirmed, "o teste de login com ela falhou: " + loginErr.Error()
	}
	return panelKeyRemoved, ""
}

// findPanelKey procura a chave geral nos AuthorizedKeysFile. found é o arquivo onde ela está;
// why explica por que não dá para garantir que ela não está em lugar nenhum.
func (a *App) findPanelKey(c *ssh.Client, cp connParams, pr probe) (found, why string) {
	f := strings.Fields(a.panelPub)
	if len(f) < 2 || !reUnixUser.MatchString(cp.User) {
		return "", "nome de usuário ou chave fora do padrão"
	}
	ip, port, err := sshConn(c)
	if err != nil {
		return "", err.Error()
	}
	script := strings.NewReplacer("{{USER}}", cp.User, "{{IP}}", ip.String(), "{{PORT}}", strconv.Itoa(port)).Replace(sshdKeysScript)
	out, err := runAsRoot(c, pr, cp.Password, script, nil)
	if err != nil {
		return "", "não foi possível ler a configuração do sshd: " + err.Error()
	}
	var files, command string
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		switch strings.ToLower(k) {
		case "authorizedkeysfile":
			files = v
		case "authorizedkeyscommand":
			command = v
		}
	}
	if files == "" {
		return "", "o sshd não informou o AuthorizedKeysFile"
	}
	// a home e o uid são os do usuário do SSH, não os do root
	who, err := sshRun(c, `echo "HOME:$HOME"; echo "UID:$(id -u)"`, nil, 10*time.Second)
	home, uid := marker(who, "HOME:"), marker(who, "UID:")
	if err != nil || home == "" || uid == "" {
		return "", "não foi possível descobrir a pasta do usuário"
	}
	paths, ok := authorizedKeysPaths(files, cp.User, home, uid)
	if !ok {
		return "", "AuthorizedKeysFile com formato que o painel não interpreta: " + files
	}
	if len(paths) > 0 {
		check := `for f in '` + strings.Join(paths, `' '`) + `'; do [ -e "$f" ] || continue; grep -qF -e '` + f[1] + `' -- "$f" 2>/dev/null; ` +
			`case $? in 0) echo "FOUND:$f";; 1) ;; *) echo "UNREAD:$f";; esac; done; echo CHECKED`
		out, err = sshRun(c, check, nil, 15*time.Second)
		if err != nil || !strings.Contains(out, "CHECKED") {
			return "", "não foi possível ler os arquivos de chaves"
		}
		if v := marker(out, "FOUND:"); v != "" {
			return v, ""
		}
		if v := marker(out, "UNREAD:"); v != "" {
			return "", "não foi possível ler " + v
		}
	}
	if command != "" && command != "none" {
		return "", "o sshd também busca chaves por AuthorizedKeysCommand"
	}
	return "", ""
}
