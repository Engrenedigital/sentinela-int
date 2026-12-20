// node --test mcp/  — sobe um painel falso e conversa com o MCP pelo stdio.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SECRET = 'snt_' + 'ab'.repeat(24);

test('MCP: 4 ferramentas, chave no cabeçalho e nunca na saída', async () => {
  const seen = [];
  const srv = createServer((req, res) => {
    let b = '';
    req.on('data', c => (b += c));
    req.on('end', () => {
      seen.push({ m: req.method, u: req.url, auth: req.headers.authorization, body: b });
      res.setHeader('Content-Type', 'application/json');
      if (req.url.endsWith('/apply') && !JSON.parse(b).totp) { res.statusCode = 403; return res.end('{"error":"Servidor de produção: aplicar atualização exige o código do 2FA.","need_totp":true}'); }
      res.end(JSON.stringify({ ok: true, url: req.url }));
    });
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const p = spawn(process.execPath, [fileURLToPath(new URL('./sentinela-mcp.mjs', import.meta.url))], {
    env: { ...process.env, SENTINELA_URL: 'http://127.0.0.1:' + srv.address().port, SENTINELA_TOKEN: SECRET },
  });
  let out = '';
  p.stdout.on('data', d => (out += d));
  const lines = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'listar_pendencias', arguments: {} } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'previa_atualizacao', arguments: { server_id: 'ci', todos: true } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'aplicar_atualizacao', arguments: { server_id: 'prod', preview_id: 'x', pacotes: ['rsync'], motivo: 't' } } },
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'ver_resultado', arguments: { server_id: '../../api/servers' } } },
    { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'ver_resultado', arguments: { server_id: 'ci' } } },
  ];
  for (const l of lines) p.stdin.write(JSON.stringify(l) + '\n');
  await new Promise(r => setTimeout(r, 1500));
  p.kill(); srv.close();
  const res = Object.fromEntries(out.trim().split('\n').map(l => JSON.parse(l)).map(m => [m.id, m]));
  assert.equal(res[1].result.serverInfo.name, 'sentinela');
  assert.deepEqual(res[2].result.tools.map(t => t.name), ['listar_pendencias', 'previa_atualizacao', 'aplicar_atualizacao', 'ver_resultado']);
  assert.ok(!res[3].result.isError);
  assert.match(res[5].result.content[0].text, /2FA/);
  assert.equal(res[5].result.isError, true);
  assert.equal(res[6].result.isError, true, 'server_id com ../ tem que ser recusado');
  assert.ok(seen.every(s => s.auth === 'Bearer ' + SECRET));
  assert.ok(seen.every(s => s.u.startsWith('/api/v1/')));
  assert.deepEqual(seen.map(s => s.m + ' ' + s.u).sort(), ['GET /api/v1/updates', 'POST /api/v1/servers/ci/updates/preview', 'POST /api/v1/servers/prod/updates/apply', 'GET /api/v1/servers/ci/updates/status'].sort());
  assert.ok(!out.includes(SECRET), 'a chave apareceu na saída do MCP');
});
