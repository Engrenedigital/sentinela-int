#!/usr/bin/env node
// MCP (stdio) do Sentinela: 4 ferramentas de atualização de pacotes. Sem dependências.
//
// Toda regra fica no painel (escopo, servidores, IP, validade, 2FA em produção, auditoria);
// isto só repassa. A chave snt_ vem de SENTINELA_TOKEN ou do arquivo SENTINELA_TOKEN_FILE
// (padrão ~/.config/sentinela/token, permissão 600) e nunca é impressa.
//
// O endereço do painel vem de SENTINELA_URL (obrigatório).
//
//   claude mcp add sentinela -e SENTINELA_URL=https://painel.exemplo.com -- node /caminho/sentinela-mcp.mjs
import { readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const BASE = (process.env.SENTINELA_URL || '').replace(/\/+$/, '');
const TOKEN_FILE = process.env.SENTINELA_TOKEN_FILE || join(homedir(), '.config', 'sentinela', 'token');

function token() {
  if (process.env.SENTINELA_TOKEN) return process.env.SENTINELA_TOKEN.trim();
  let st;
  try { st = statSync(TOKEN_FILE); } catch { throw new Error('Sem chave: crie no painel (Configurações → Chaves de API) e grave em ' + TOKEN_FILE + ' com permissão 600.'); }
  if (st.mode & 0o077) throw new Error(TOKEN_FILE + ' está legível por outros usuários: rode chmod 600 nele.');
  return readFileSync(TOKEN_FILE, 'utf8').trim();
}

async function call(method, path, body) {
  if (!BASE) throw new Error('Defina SENTINELA_URL com o endereço do painel (ex.: https://painel.exemplo.com).');
  const r = await fetch(BASE + path, {
    method,
    headers: Object.assign({ Authorization: 'Bearer ' + token() }, body ? { 'Content-Type': 'application/json' } : {}),
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(6 * 60 * 1000), // a prévia roda apt-get update (até 5 min)
  });
  let data;
  try { data = await r.json(); } catch { data = {}; }
  if (!r.ok) {
    const e = new Error('HTTP ' + r.status + ': ' + (data.error || r.statusText));
    e.data = data;
    throw e;
  }
  return data;
}

const id = s => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(s)) throw new Error('server_id inválido');
  return encodeURIComponent(s);
};

const TOOLS = [
  {
    name: 'listar_pendencias',
    description: 'Lista os servidores que a chave alcança, se são de produção (aplicar exige o código 2FA do dono), o resumo do agente (pendentes, segurança, reinício, kernel, tempo ligado) e a última prévia feita. Não mede nada: sem prévia (last_preview nulo) as pendências são desconhecidas; use previa_atualizacao com todos=true.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    run: () => call('GET', '/api/v1/updates'),
  },
  {
    name: 'previa_atualizacao',
    description: 'Roda a prévia no servidor (apt-get update se a lista tiver mais de 15 min; não instala nada). Devolve preview_id e os pacotes, marcando os de segurança e os sensíveis (reiniciam serviço). Por padrão só pacotes de segurança; todos=true inclui Docker, systemd, bancos etc.',
    inputSchema: { type: 'object', properties: { server_id: { type: 'string' }, todos: { type: 'boolean', default: false } }, required: ['server_id'], additionalProperties: false },
    run: a => call('POST', '/api/v1/servers/' + id(a.server_id) + '/updates/preview', { all: !!a.todos }),
  },
  {
    name: 'aplicar_atualizacao',
    description: 'Instala pacotes escolhidos de uma prévia recente (até 2 h) em UM servidor, em segundo plano: só atualiza, não remove pacote, mantém configurações, não reinicia o servidor. Em servidor de produção exige codigo_2fa, que só o dono tem: peça a ele no momento, nunca invente. O motivo vai para a auditoria.',
    inputSchema: {
      type: 'object',
      properties: {
        server_id: { type: 'string' },
        preview_id: { type: 'string' },
        pacotes: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 500 },
        motivo: { type: 'string', maxLength: 300 },
        codigo_2fa: { type: 'string', pattern: '^[0-9]{6}$' },
      },
      required: ['server_id', 'preview_id', 'pacotes', 'motivo'],
      additionalProperties: false,
    },
    run: a => call('POST', '/api/v1/servers/' + id(a.server_id) + '/updates/apply',
      { preview_id: a.preview_id, packages: a.pacotes, reason: a.motivo, totp: a.codigo_2fa || '' }),
  },
  {
    name: 'ver_resultado',
    description: 'Estado da última atualização do servidor: em andamento ou não, código de saída (0 = ok; 10/11 = nada instalado; 99 = interrompida), se precisa reiniciar, serviços que ainda usam bibliotecas antigas e o fim do log.',
    inputSchema: { type: 'object', properties: { server_id: { type: 'string' } }, required: ['server_id'], additionalProperties: false },
    run: a => call('GET', '/api/v1/servers/' + id(a.server_id) + '/updates/status'),
  },
];

const send = m => process.stdout.write(JSON.stringify(m) + '\n');

async function handle(msg) {
  const { id: rid, method, params } = msg;
  if (rid === undefined) return; // notificação
  try {
    switch (method) {
      case 'initialize':
        return send({ jsonrpc: '2.0', id: rid, result: {
          protocolVersion: (params && params.protocolVersion) || '2025-06-18',
          capabilities: { tools: {} },
          serverInfo: { name: 'sentinela', version: '1.0.0' },
        } });
      case 'ping':
        return send({ jsonrpc: '2.0', id: rid, result: {} });
      case 'tools/list':
        return send({ jsonrpc: '2.0', id: rid, result: { tools: TOOLS.map(({ run, ...t }) => t) } });
      case 'tools/call': {
        const t = TOOLS.find(x => x.name === (params && params.name));
        if (!t) return send({ jsonrpc: '2.0', id: rid, error: { code: -32602, message: 'ferramenta desconhecida' } });
        try {
          const out = await t.run((params && params.arguments) || {});
          return send({ jsonrpc: '2.0', id: rid, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] } });
        } catch (e) {
          const extra = e.data && (e.data.need_totp || e.data.need_totp_setup) ? ' (servidor de produção: peça ao dono o código do 2FA)' : '';
          return send({ jsonrpc: '2.0', id: rid, result: { isError: true, content: [{ type: 'text', text: e.message + extra }] } });
        }
      }
      default:
        return send({ jsonrpc: '2.0', id: rid, error: { code: -32601, message: 'método não suportado: ' + method } });
    }
  } catch (e) {
    send({ jsonrpc: '2.0', id: rid, error: { code: -32603, message: e.message } });
  }
}

createInterface({ input: process.stdin }).on('line', l => {
  if (!l.trim()) return;
  let m;
  try { m = JSON.parse(l); } catch { return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'JSON inválido' } }); }
  handle(m);
});
