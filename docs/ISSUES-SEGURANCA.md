# Issues de segurança — revisão de dezembro de 2026

Cada item foi **reproduzido com um teste em Go** contra o código real (handlers de verdade,
sem mock que pule checagem) e revisado por um verificador independente. Status: **corrigidas**
(exceto a #13, aceita e documentada); o teste de regressão de cada uma fica em
`internal/server/seguranca_*_test.go`, e o ataque original foi rodado de novo contra a
correção e falhou.

Severidade considerando o uso real: um painel de administração único, atrás de proxy HTTPS,
com agentes nos servidores monitorados.

---

## #1 — Limite de tentativas de login burlável por concorrência · **média**

**Onde:** `hLogin` (`internal/server/app.go`), `confirmAdmin` (`internal/server/harden.go`),
limitador em `internal/server/auth.go`.

**Problema:** o handler consulta `lim.blocked(ip)`, confere a senha (PBKDF2, ~0,3 s) e só
depois chama `lim.fail(ip)`. Requisições simultâneas passam todas pelo `blocked()` antes de
qualquer falha ser registrada.

**Reprodução:** em série, 20 tentativas → 5 conferidas, resto 429 (o limite funciona).
Em rajada, 200 tentativas simultâneas do mesmo IP → 199 senhas conferidas, **nenhum 429**, e
a senha certa no meio da rajada entrou. `confirmAdmin`: 200 de 200 conferidas.

**Correção:** reservar a tentativa de forma atômica antes de conferir a senha
(`lim.try(ip)` conta e bloqueia sob o mesmo mutex; sucesso perdoa). Semáforo pequeno em volta
do PBKDF2 para não deixar a CPU ser usada como DoS. Alerta `panel_block` só na transição para
bloqueado.

## #2 — Login errado sem autenticação apaga a trilha de auditoria · **média/alta**

**Onde:** `hLogin` grava um evento `admin` a cada falha; `addEvent` (`internal/server/store.go`)
guarda só os 5000 mais recentes, sem distinguir tipo.

**Problema:** somado ao #1 (e ao #11), alguém **sem credencial** gera milhares de eventos
"tentativa recusada" e empurra para fora do histórico os logins, as visualizações de
credencial e as ações administrativas.

**Correção:** eventos de auditoria (admin, reveal, credenciais) com cota própria, que eventos
de origem externa (login errado, agentes) não conseguem expulsar; falhas repetidas do mesmo
IP agregadas em vez de um evento por tentativa.

## #3 — Relatório de agente sem limite apaga histórico e dispara milhares de alertas · **média**

**Onde:** `hReport` (`internal/server/app.go`).

**Problema:** não há limite de logins por relatório, o `IP` não é validado como IP, cada IP
novo vira evento + alerta + notificação (WhatsApp/Telegram), e `KnownIPs` cresce sem limite.

**Reprodução:** um relatório de 563 KB com 6000 logins falsos (`"nao-e-ip-N"`) deixou o store
com 5000 eventos, **nenhum** evento antigo sobreviveu (inclusive login no painel e
visualização de credencial), `KnownIPs` = 6000 e 6000 chamadas de alerta. Exige o token do
agente (root no servidor monitorado).

**Correção:** limitar logins por relatório, validar IP/usuário/método, ignorar logins muito
antigos, agregar alertas de IP novo em uma notificação por relatório, limitar `KnownIPs`.
Também: os alertas tipados (firewall, fail2ban, SSH, disco) passam pelo mesmo limite de
notificações por servidor e por tipo; o teto geral de eventos reserva a cota de cada servidor
cadastrado (e das falhas de login no painel), para um agente não expulsar o histórico dos
outros; logins aceitos até 7 dias (a janela do agente) e o agente envia os 200 mais antigos
por relatório, sem perder o resto.

## #4 — Sessão roubada obtém a senha do servidor sem digitar a senha do painel · **média**

**Onde:** `hUpdate` (`internal/server/app.go`), `hNotifySave` (`internal/server/notify.go`).

**Problema:** `PUT /api/servers/{id}` com outro host mantém a senha guardada, zera a chave de
host fixada e conecta no host novo. Não pede a senha do painel, não registra "reveal" nem
alerta. O mesmo com a chave do papi-go ao trocar só o endereço.

**Reprodução:** trocando o host para um servidor SSH falso no teste, ele recebeu
`root:<senha guardada>`. Nenhum evento gravado.

**Correção:** trocar host/porta/usuário ou aceitar chave de host nova sem enviar credenciais
novas exige a senha do painel (ou sessão elevada) e gera evento + alerta. Trocar o endereço do
papi-go exige reenviar a API key ou a senha do painel; desligar tipos de alerta exige a senha.

## #5 — 2FA pode ser ligado/trocado sem senha, e o código pode ser reusado · **média**

**Onde:** `hTOTPSetup`/`hTOTPEnable` (`internal/server/app.go`), `totpVerify` (`internal/server/auth.go`).

**Reprodução:** só com o cookie, o segredo do 2FA foi trocado pelo do atacante (o dono fica
trancado para fora). O mesmo código foi aceito duas vezes.

**Correção:** exigir a senha do painel (com limitador) para ligar/trocar o 2FA; lembrar o
último passo TOTP aceito e recusar reuso.

## #6 — Sessões e terminais sobrevivem à troca de senha e ao logout · **média**

**Onde:** `hPassword` (`internal/server/app.go`), `sessions` (`internal/server/auth.go`),
laço do `hTerminal` (`internal/server/terminal.go`).

**Reprodução:** após trocar a senha, a sessão do atacante continuou válida; o terminal
continuou executando comandos depois do logout. A elevação de 5 minutos também sobrevive.

**Correção:** trocar a senha ou ligar/desligar o 2FA derruba todas as outras sessões e
elevações; o terminal confere a sessão periodicamente e fecha quando ela cai ou expira.

## #7 — Trocar a senha e desligar o 2FA sem limite de tentativas · **baixa**

**Onde:** `hPassword`, `hTOTPDisable` (`internal/server/app.go`) chamam `checkAdminPassword`
direto. **Reprodução:** 30 senhas erradas → 30 × 403, nenhum 429, e a certa passou.
**Correção:** passar pelo mesmo limitador atômico do #1.

## #8 — Endpoint do agente lê o corpo antes de conferir o token; sem timeouts · **baixa**

**Onde:** `hReport` (`internal/server/app.go`), `Store.Update` (`internal/server/store.go`),
`cmd/server/main.go`. **Reprodução:** token falso → 4 MB lidos e decodificados, `dirty=true`
(força regravar o arquivo de dados); `http.Server` só tem `ReadHeaderTimeout`.
**Correção:** procurar o token antes de ler o corpo; só marcar `dirty` se algo mudou;
`ReadTimeout`/`IdleTimeout` no servidor.

## #9 — Código de configuração inicial sem limite de tentativas · **baixa**

**Onde:** `hSetup` (`internal/server/app.go`). **Reprodução:** 2000 tentativas erradas do mesmo IP
sem bloqueio; o código tem 32 bits. Só importa antes do primeiro acesso.
**Correção:** limitador, código maior e acesso sincronizado ao `setupCode`.

## #10 — Filtro de `include`/`env_file` em stacks burlável com chave entre aspas · **baixa**

**Onde:** `reComposeReads`/`validStack` (`internal/server/dockerops_create.go`).
**Reprodução:** `"include":`, `'env_file':` e chave explícita YAML passam pela regex.
**Correção:** decidir a partir do YAML interpretado (parser), não de uma regex no texto.

## #11 — Limite por IP não segura um bloco IPv6 · **baixa**

**Onde:** limitador (`internal/server/auth.go`). Cada endereço IPv6 conta separado; quem tem
um /64 troca de endereço à vontade. **Correção:** agrupar IPv6 por /64 no limitador.

## #12 — Usuário SSH do cadastro não validado antes de entrar em script root · **baixa**

**Onde:** `serverInput.clean` (`internal/server/app.go`), `people.go`.
**Reprodução:** `User="deploy'; echo QA_INJECTED; : '"` foi aceito e gerou
`U='deploy'; echo QA_INJECTED; …` no script. Só o administrador cadastra.
**Correção:** validar `User` com `reUnixUser` em `clean()`.

## #13 — Cada agente recebe os IPs públicos de todos os servidores · **baixa (aceita)**

**Onde:** `publicPeers` (`internal/server/app.go`). É intencional: o agente usa a lista para
reconhecer conexões entre servidores do painel. Um servidor comprometido aprende o
inventário de IPs públicos. **Decisão:** manter e documentar; os IPs não dão acesso.
