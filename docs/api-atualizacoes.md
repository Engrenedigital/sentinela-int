# API de atualizações para agentes (chaves `snt_`)

Só atualização de pacotes apt. Nada de terminal, credenciais, env ou reinício.

## Criar a chave (na tela)
Configurações → Chaves de API: nome, servidores, IPs de origem (IP ou faixa, obrigatório), validade (1–30 dias, ou sem prazo até revogar),
"pode aplicar". Pede a senha do painel e o código do 2FA. O segredo (`snt_` + 48 hex) aparece uma vez; o painel guarda só o SHA-256.

## Produção
Todo servidor é produção por padrão: aplicar (pela chave ou pela tela) exige o código do 2FA, que vale uma vez.
Só o dono, com senha + 2FA, marca um servidor como teste/CI (Configurações → Servidores de produção).

## Rotas (`Authorization: Bearer snt_…`)
| Rota | Escopo | O quê |
|---|---|---|
| `GET /api/v1/updates` | read | servidores da chave, produção sim/não, resumo do agente, última prévia |
| `POST /api/v1/servers/{id}/updates/preview` `{all}` | read | prévia; devolve `preview_id` |
| `POST /api/v1/servers/{id}/updates/apply` `{preview_id, packages, reason, totp}` | apply | só pacotes da prévia (até 2 h); `totp` em produção |
| `GET /api/v1/servers/{id}/updates/status` | read | em andamento, código, reinício, serviços, log |
| `GET /api/v1/audit?n=` | read | últimas chamadas desta chave e se a cadeia está íntegra |

Negações: 401 (sem chave, inventada, vencida, revogada), 403 (IP, escopo, servidor, 2FA), 409 (prévia velha/trocada), 422 (pacote fora da prévia, sem motivo).

## Auditoria
`/data/audit.jsonl` (mesmo volume), uma linha por chamada aceita ou negada, aberta só com O_APPEND.
Cada linha tem `prev` (hash da anterior) e `hash`: editar ou apagar linha aparece como "cadeia quebrada" na tela e em `chain_ok`.
Quem tem root no servidor do painel ainda pode reescrever o arquivo inteiro; a cadeia mostra, não impede.

## MCP
`mcp/sentinela-mcp.mjs` (Node, sem dependências): `listar_pendencias`, `previa_atualizacao`, `aplicar_atualizacao`, `ver_resultado`.
Endereço do painel em `SENTINELA_URL` (obrigatório). Chave em `SENTINELA_TOKEN` ou no arquivo `~/.config/sentinela/token` (600; recusa se outros puderem ler).
`claude mcp add sentinela -e SENTINELA_URL=https://painel.exemplo.com -- node /caminho/mcp/sentinela-mcp.mjs`
