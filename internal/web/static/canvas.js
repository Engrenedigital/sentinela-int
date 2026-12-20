'use strict';
// Tela principal: mapa da infraestrutura. Servidores (com agente) + serviços manuais em
// redes; ligações descobertas pelos agentes + conexões manuais. Arrastar move o nó (posição
// salva no painel); clicar abre o painel lateral com o que o card mostrava.
// Depende de app.js (h, fill, api, ip, ipMask, icon, toast, modal, askPassword, timeEl, STATUS…).

const KIND_LABEL = { db: 'Banco de dados', cache: 'Cache', web: 'Web / proxy', proxy: 'Proxy reverso', ssh: 'SSH', queue: 'Fila', search: 'Busca',
  docker: 'Docker', files: 'Arquivos', voip: 'VoIP', metrics: 'Métricas', vpn: 'VPN', mail: 'E-mail', dns: 'DNS', app: 'Aplicação / API',
  cloud: 'Nuvem / CDN', gpu: 'GPU' };
const GROUP_KIND = { edge: 'Borda / CDN', overlay: 'Overlay (Swarm/K8s)', vpc: 'Rede privada (VPC)', local: 'Rede local', custom: 'Outra' };
const GROUP_COLOR = { edge: '#f6821f', overlay: '#4cc2ff', vpc: '#3fb950', local: '#a371f7', custom: '#8b98a8' };
const PROTO_PORT = { postgresql: 5432, mysql: 3306, redis: 6379, mongodb: 27017, http: 80, https: 443, grpc: 50051, ssh: 22, amqp: 5672, kafka: 9092 };
Object.assign(SVC_ICONS, {
  cloud: 'M7 18h11a4 4 0 0 0 .7-7.9A6 6 0 0 0 7.1 9 4.5 4.5 0 0 0 7 18z',
  gpu: 'M4 7h16v10H4z M8 7V4 M12 7V4 M16 7V4 M8 20v-3 M12 20v-3 M16 20v-3 M8 10h8v4H8z',
  proxy: 'M4 12h6 M14 12h6 M10 8l4 4-4 4 M4 6v12 M20 6v12',
});
Object.assign(SVC_COLOR, { cloud: '#f6821f', gpu: '#a371f7', proxy: '#4cc2ff' });

// Estado da tela.
//   data     resposta de /api/netmap (o que os agentes viram + o "canvas" salvo)
//   net      rede filtrada na barra ('' = todas, '-' = sem rede, ou o id da rede)
//   selected nó aberto no painel lateral;  linking: criação de conexão em andamento
//   view     zoom/deslocamento {k, x, y};  pos: posição de cada nó no "mundo"
//   pinned   nós com posição escolhida pelo usuário (o layout automático não mexe)
//   dirtyPos posições arrastadas ainda não gravadas no painel
//   ctr      container aberto no painel lateral (nome; o servidor é o selected)
//   ctrOpen  servidores com os containers expandidos no mapa (lembrado no navegador)
//   ctrFold  grupos de containers recolhidos no painel;  ctrSearch: busca na lista
//   ocupado  gestos e gravações em andamento; versao muda quando um começa ou termina;
//   refazer  o refresh descartou uma resposta e precisa buscar de novo quando desocupar
//   live     containers relidos por SSH depois de uma ação {id: {at, list}}: valem até o agente enviar algo mais novo
const map = { data: null, net: '', search: '', selected: null, linking: null, view: null, pos: {}, dirtyPos: {}, pinned: new Set(),
  ctr: null, ctrOpen: new Set(), ctrFold: new Set(), ctrSearch: '', live: {}, ocupado: 0, versao: 0, refazer: false, menuOrg: false };
try { map.ctrOpen = new Set(JSON.parse(localStorage.getItem('sentinela-ctr') || '[]')); } catch (e) { /* sem storage: tudo recolhido */ }

// Marca um gesto ou gravação em andamento; chame o retorno no fim (em finally). O refresh não aplica
// resposta pedida antes disso: ela traria o estado velho por cima do que o usuário acabou de fazer.
function ocupar() {
  map.ocupado++; map.versao++;
  return () => {
    map.ocupado--; map.versao++;
    if (!map.ocupado && map.refazer) { map.refazer = false; refresh(); }
  };
}
async function gravar(method, url, body) {
  const livre = ocupar();
  try { return await api(method, url, body); } finally { livre(); }
}

function showDashboard() {
  const stats = h('div', { class: 'stats' });
  const chips = h('div', { class: 'net-chips', role: 'toolbar', 'aria-label': 'Filtrar por rede' });
  const search = h('input', { type: 'search', placeholder: 'Buscar nome, IP ou tag…', 'aria-label': 'Buscar no mapa',
    oninput: e => { map.search = e.target.value.toLowerCase(); drawMap(); } });
  const eye = h('button', { class: 'btn eye', type: 'button', onclick: () => {
    showIPs = !showIPs;
    try { localStorage.setItem('sentinela-ips', showIPs ? '1' : '0'); } catch (e) { /* sem storage */ }
    applyIPs();
  } });
  const addMenu = h('div', { class: 'menu' },
    h('button', { class: 'btn primary', type: 'button', 'aria-haspopup': 'menu', onclick: e => e.currentTarget.parentElement.classList.toggle('open') }, '+ Adicionar'),
    h('div', { class: 'menu-list', role: 'menu' },
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); serverForm(); } }, icon2('server'), ' Servidor (com SSH)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); serviceModal(); } }, icon2('db'), ' Serviço (banco, API, CDN…)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); groupModal(); } }, icon2('cloud'), ' Rede (VPC, overlay, borda…)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); noteModal(); } }, icon2('files'), ' Quadro (cor e texto)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); startLinking(); } }, icon2('app'), ' Conexão entre dois nós')));
  const side = h('aside', { class: 'side', 'aria-live': 'polite' });
  const stage = h('div', { class: 'stage' });
  fill(app,
    h('header', { class: 'top' },
      h('div', { class: 'brand' }, 'Senti', h('b', null, 'nela')), stats, h('div', { class: 'spacer' }), search, eye, addMenu,
      h('button', { class: 'btn', onclick: () => historyModal() }, 'Histórico'),
      h('button', { class: 'btn', onclick: settingsModal }, 'Configurações'),
      h('button', { class: 'btn', onclick: async () => { await api('POST', '/api/logout'); boot(); } }, 'Sair')),
    h('div', { class: 'netbar' }, chips, h('span', { class: 'linkhint', hidden: true })),
    h('div', { class: 'workspace' }, stage, side));
  map.el = { stats, chips, side, stage };
  document.addEventListener('click', e => { if (!e.target.closest('.menu')) closeMenus(); });
  document.addEventListener('pointerdown', fechaMenusFora, true);
  document.addEventListener('keydown', fechaMenusEsc);
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && map.linking) stopLinking(); });
  applyIPs();
  refresh = async () => {
    try {
      const versao = map.versao;
      const [srv, m] = await Promise.all([api('GET', '/api/servers'), api('GET', '/api/netmap')]);
      if (map.ocupado) { map.refazer = true; return; } // quem estiver ocupando chama de novo ao terminar
      if (map.versao !== versao) return refresh(); // algo foi gravado enquanto a resposta vinha
      servers = srv; map.data = m;
      for (const s of servers) {
        const l = map.live[s.id], got = s.report ? new Date(s.report.collected_at).getTime() : Infinity;
        if (!l) continue;
        // o que o agente já coletou depois da releitura/ação deixa de ser reaplicado
        if (got >= (l.at || 0)) { delete l.list; delete l.services; }
        if (got >= (l.imgAt || 0)) delete l.images;
        if (s.report && (l.list || l.images)) applyLive(s, l); else delete map.live[s.id];
      }
      const salvas = m.canvas.pos || {};
      for (const id of map.pinned) if (!salvas[id] && !map.dirtyPos[id]) { map.pinned.delete(id); delete map.pos[id]; } // solto no servidor
      for (const [id, p] of Object.entries(salvas)) if (!map.dirtyPos[id]) { map.pos[id] = p; map.pinned.add(id); }
      // não redesenha o painel enquanto a busca de containers tem o foco (perderia o que está sendo digitado)
      const keep = focusKey();
      drawStats(); drawChips(); drawMap(); if (map.selected && !document.activeElement?.classList.contains('ctr-search')) drawSide();
      restoreFocus(keep);
    } catch (e) { /* tenta de novo no próximo ciclo */ }
  };
  refresh();
  pollTimer = setInterval(() => { if (!map.ocupado) refresh(); }, 15000);
}
const closeMenus = () => {
  map.menuOrg = false;
  document.querySelectorAll('.menu.open').forEach(m => { m.classList.remove('open'); m.firstElementChild.setAttribute('aria-expanded', 'false'); });
};
// Na captura: os nós e quadros param o pointerdown antes de ele chegar ao documento.
const fechaMenusFora = e => { if (!e.target.closest('.menu')) closeMenus(); };
function fechaMenusEsc(e) {
  const m = e.key === 'Escape' && document.querySelector('.menu.open');
  if (m) { closeMenus(); m.firstElementChild.focus(); }
}

function drawStats() {
  const on = servers.filter(s => s.status === 'online').length;
  const off = servers.filter(s => s.status === 'offline' || s.reachable === false).length;
  const scored = servers.filter(s => s.score);
  const avg = scored.length ? Math.round(scored.reduce((a, s) => a + s.score.value, 0) / scored.length) : null;
  fill(map.el.stats,
    h('span', { class: 'stat' }, h('b', null, servers.length), 'servidores'),
    h('span', { class: 'stat' }, h('b', { class: 'ok' }, on), 'no ar'),
    h('span', { class: 'stat' }, h('b', { class: off ? 'bad' : '' }, off), 'fora do ar'),
    avg != null ? h('span', { class: 'stat' }, h('b', null, avg), 'segurança média') : null);
}

// ---------- modelo: junta o que os agentes viram com o que o usuário desenhou ----------

// model() junta numa estrutura só o que os agentes descobriram (servidores, máquinas vistas
// na rede, conexões detectadas) e o que o usuário desenhou (serviços, redes, conexões
// manuais, rede escolhida para cada nó). É recalculado a cada desenho: é barato e evita
// estado duplicado.
function model() {
  const m = map.data, c = m.canvas;
  const nodes = new Map();
  m.nodes.forEach(n => nodes.set(n.id, { ...n, type: n.known ? 'server' : 'ghost', kind: n.known ? 'server' : 'unknown' }));
  c.services.forEach(s => nodes.set(s.id, { id: s.id, name: s.name, type: 'service', kind: s.kind, ips: s.host ? [s.host] : [], networks: [], svc: s }));
  // Redes: grupos com nome + redes privadas descobertas (CIDR) que nenhum grupo assumiu.
  const groups = c.groups.map(g => ({ ...g, color: g.color || GROUP_COLOR[g.kind], named: true }));
  const claimed = new Set(groups.map(g => g.cidr).filter(Boolean));
  m.networks.filter(n => !claimed.has(n)).forEach(n => groups.push({ id: 'net:' + n, name: 'Rede privada', cidr: n, kind: 'vpc', color: GROUP_COLOR.vpc }));
  const byCidr = new Map(groups.filter(g => g.cidr).map(g => [g.cidr, g.id]));
  for (const n of nodes.values()) {
    n.group = c.node_net[n.id] || (n.networks || []).map(x => byCidr.get(x)).find(Boolean) || '';
  }
  const edges = [
    ...m.edges.map(e => ({ ...e, id: 'auto:' + e.from + e.to + e.port, auto: true, protocol: 'tcp' })),
    ...c.links.map(l => { const [svc, kind] = serviceFor(l.port, l.protocol); return { ...l, service: l.label || svc, kind, manual: true, count: 0 }; }),
  ].filter(e => nodes.has(e.from) && nodes.has(e.to));
  return { nodes, groups, edges };
}

// Nome e ícone de uma conexão manual a partir da porta (5432 → PostgreSQL) ou do protocolo.
function serviceFor(port, proto) {
  const known = { 22: ['SSH', 'ssh'], 80: ['HTTP', 'web'], 443: ['HTTPS', 'web'], 3306: ['MySQL', 'db'], 5432: ['PostgreSQL', 'db'], 27017: ['MongoDB', 'db'],
    6379: ['Redis', 'cache'], 11211: ['Memcached', 'cache'], 5672: ['RabbitMQ', 'queue'], 9092: ['Kafka', 'queue'], 9200: ['Elasticsearch', 'search'],
    2375: ['Docker API', 'docker'], 2376: ['Docker API', 'docker'], 2377: ['Docker Swarm', 'docker'], 8080: ['HTTP alt', 'web'], 50051: ['gRPC', 'app'] };
  if (known[port]) return known[port];
  return [(proto || 'tcp').toUpperCase() + ' ' + port, proto === 'http' || proto === 'https' ? 'web' : 'app'];
}

// ---------- barra de redes ----------

function drawChips() {
  const { nodes, groups } = model();
  const count = id => [...nodes.values()].filter(n => (id === '' ? true : id === '-' ? !n.group : n.group === id)).length;
  const chip = (id, label, color, extra) => h('button', { class: 'net-chip' + (map.net === id ? ' on' : ''), type: 'button', 'aria-pressed': String(map.net === id),
    style: color ? '--chip:' + color : null, onclick: () => { map.net = map.net === id && id !== '' ? '' : id; drawChips(); drawMap(); } },
    color ? h('i', { class: 'dot', style: 'background:' + color }) : null, label, h('small', null, count(id)), extra);
  fill(map.el.chips,
    chip('', 'Todas as redes'),
    groups.map(g => chip(g.id, [g.name, g.cidr ? h('span', { class: 'mono' }, ' ', ip(g.cidr)) : null], g.color)),
    count('-') ? chip('-', 'Sem rede', '#5d6b7c') : null,
    h('button', { class: 'net-chip add', type: 'button', onclick: () => groupModal() }, '+ Rede'));
}

// ---------- desenho ----------

const NODE_R = 30;
const CW = 190, RH = 132; // passo mínimo entre colunas e entre linhas; nó que ocupa mais afasta os vizinhos
const GX = 40, GY = 24;   // folga mínima entre as caixas de dois vizinhos (lado a lado, um sobre o outro)
const TYPE_ORDER = { server: 0, service: 1, ghost: 2 };
// Posições: o que o usuário arrastou fica onde ele pôs. O resto é arrumado por rede: cada
// rede é um bloco; dentro dele, colunas por "camada" (quem conecta à esquerda, quem recebe à
// direita), para as ligações correrem num sentido só e não cruzarem por cima dos nós.
function autoLayout(nodes, groups, edges) {
  const order = [...groups.map(g => g.id), ''];
  const GAP = 80;
  const { caixa, area } = medidasDoMapa(groups);
  const out = new Map(), inc = new Map();
  edges.forEach(e => { (out.get(e.from) || out.set(e.from, []).get(e.from)).push(e.to); (inc.get(e.to) || inc.set(e.to, []).get(e.to)).push(e.from); });
  // camada = maior distância de uma origem (ignora ciclos: no máximo 6 passos)
  const layer = new Map();
  const depth = (id, seen) => {
    if (layer.has(id)) return layer.get(id);
    if (seen.has(id) || seen.size > 6) return 0;
    seen.add(id);
    const d = Math.max(0, ...(inc.get(id) || []).map(p => depth(p, seen) + 1));
    seen.delete(id); layer.set(id, d); return d;
  };
  // Um bloco por rede: posições relativas dos nós livres e o retângulo que o bloco ocupa.
  const blocos = [];
  order.forEach(gid => {
    const all = [...nodes.values()].filter(n => n.group === gid);
    const free = all.filter(n => !map.pinned.has(n.id));
    if (!free.length) return;
    // camadas relativas dentro da rede
    const cols = new Map();
    // quem não tem ligação vai para uma grade alinhada, uma faixa por tipo (servidores, serviços…)
    const iso = free.filter(n => !(out.get(n.id) || inc.get(n.id))), bands = [];
    const perRow = Math.max(4, Math.ceil(Math.sqrt(iso.length * 1.6)));
    Object.values(TYPE_ORDER).forEach(t => {
      const l = iso.filter(n => TYPE_ORDER[n.type] === t).sort((a, b) => a.name.localeCompare(b.name));
      for (let i = 0; i < l.length; i += perRow) bands.push(l.slice(i, i + perRow));
    });
    free.filter(n => !iso.includes(n)).forEach(n => {
      const L = Math.min(depth(n.id, new Set()), 5);
      (cols.get(L) || cols.set(L, []).get(L)).push(n);
    });
    const keys = [...cols.keys()].sort((a, b) => a - b);
    // Cada coluna tem a largura do nó mais largo. Linhas: uma grade só para as faixas; cada coluna de
    // camada é uma pilha com as alturas dos próprios nós, centrada na altura do bloco.
    const x = [], cel = (n, c, l) => { const k = { n, c, l, caixa: caixa(n) }; x.push(k); return k; };
    const faixasCel = bands.flatMap((b, bi) => b.map((n, i) => cel(n, keys.length + i, bi)));
    const pilhas = keys.map((k, ci) => cols.get(k).sort((a, b) => TYPE_ORDER[a.type] - TYPE_ORDER[b.type] || a.name.localeCompare(b.name)).map((n, i) => cel(n, ci, i)));
    const X = passos(x, 'c', 'l', 'r', CW, GX);
    const Ys = [faixasCel, ...pilhas].map(l => passos(l, 'l', 't', 'b', RH, GY)), fundo = Math.max(...Ys.map(Y => Y.at(-1) || 0));
    const rel = {};
    [faixasCel, ...pilhas].forEach((l, i) => {
      const desce = i ? (fundo - Ys[i].at(-1)) / 2 : 0;
      l.forEach(k => { rel[k.n.id] = { x: X[k.c], y: desce + Ys[i][k.l] }; });
    });
    blocos.push({ gid, all, free, rel, pinned: all.filter(n => map.pinned.has(n.id)) });
  });
  const por = (b, dx, dy) => b.free.forEach(n => { map.pos[n.id] = { x: Math.round(b.rel[n.id].x + dx), y: Math.round(b.rel[n.id].y + dy) }; });
  // Redes sem nó fixo: em prateleiras, com a largura que deixa o conjunto mais perto do formato da tela.
  const livres = blocos.filter(b => !b.pinned.length).map(b => ({ ...b, r: b.gid ? area(b.gid, b.free, b.rel) : unir(b.free.map(n => noLugar(margem(caixa(n)), b.rel[n.id]))) }));
  const ocupados = [];
  if (livres.length) {
    const prateleira = max => {
      let x = 0, y = 0, rowH = 0, larg = 0;
      const at = livres.map(({ r }) => {
        const w = r.x1 - r.x0, hh = r.y1 - r.y0;
        if (x > 0 && x + w > max) { x = 0; y += rowH + GAP; rowH = 0; }
        const p = { x, y };
        x += w + GAP; rowH = Math.max(rowH, hh); larg = Math.max(larg, p.x + w);
        return p;
      });
      return { at, nota: Math.max(larg / 2.3, y + rowH) };
    };
    const melhor = [1700, 2100, 2500, 2900, 3300].map(prateleira).reduce((a, b) => b.nota < a.nota ? b : a);
    livres.forEach((b, i) => {
      const dx = melhor.at[i].x - b.r.x0, dy = melhor.at[i].y - b.r.y0;
      por(b, dx, dy); ocupados.push(andar(b.r, dx, dy));
    });
  }
  // Rede que já tem nós fixos: os livres entram ao lado deles, sem cobrir ninguém de fora.
  blocos.filter(b => b.pinned.length).forEach(b => {
    const fixos = [...nodes.values()].filter(n => map.pinned.has(n.id) && map.pos[n.id]);
    const cx = n => noLugar(caixa(n), map.pos[n.id]);
    const daRede = fixos.filter(n => n.group === b.gid);
    const outros = [...ocupados, ...fixos.filter(n => n.group !== b.gid).map(cx),
      ...groups.filter(g => g.id !== b.gid).map(g => area(g.id, fixos.filter(n => n.group === g.id), map.pos)).filter(Boolean)];
    const base = unir(daRede.map(cx)), r = unir(b.free.map(n => noLugar(caixa(n), b.rel[n.id])));
    const topo = Math.min(...daRede.map(n => map.pos[n.id].y)), esq = Math.min(...daRede.map(n => map.pos[n.id].x));
    const tudo = (dx, dy) => b.gid ? area(b.gid, b.all, { ...map.pos, ...deslocar(b.rel, dx, dy) }) : andar(r, dx, dy);
    const bate = (dx, dy) => [...outros, ...(b.gid ? [] : daRede.map(cx))].filter(o => cruzam(tudo(dx, dy), o));
    const direita = base.x1 + GX - r.x0;
    // à direita, como sempre; numa rede, se isso puser alguém de fora na caixa dela, embaixo, à esquerda ou em cima
    let [dx, dy] = [[direita, topo], ...(b.gid ? [[esq, base.y1 + GY - r.y0], [base.x0 - GX - r.x1, topo], [esq, base.y0 - GY - r.y1]] : [])].find(([x, y]) => !bate(x, y).length) || [direita, topo];
    const solto = () => [...outros, ...daRede.map(cx)].filter(o => cruzam(andar(r, dx, dy), o)); // sem lugar ao lado: anda para a direita
    for (let hit; (hit = solto()).length;) dx = Math.max(...hit.map(o => o.x1)) + GX - r.x0;
    por(b, dx, dy); ocupados.push(tudo(dx, dy));
  });
}

// ---------- espaço que cada nó ocupa ----------
// Caixa = quanto o desenho do nó avança para cada lado do centro dele {l, r, t, b}: forma, selos, leque de
// containers aberto, nome, linha do IP ou do tipo. O Organizar, o layout automático,
// a área das redes e o "Encaixar tudo" usam todos esta mesma conta, e o leque é desenhado a partir de pontosDoLeque.

const NAME_FONT = '600 13px system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
const SUB_FONT = '11px ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace';
const nomeNoMapa = n => n.type === 'ghost' ? 'não cadastrada' : n.name;
const linhaNoMapa = n => n.type === 'service' ? KIND_LABEL[n.kind] || n.kind : '';
const larguraIP = (v, font) => Math.max(textWidth(v, font), textWidth(ipMask(v), font)); // o olho mostra e esconde sem redesenhar

// reserva: conta o leque com os anéis completos e mais um, para o mapa arrumado aguentar containers que
// aparecem depois sem um servidor cobrir o outro. O desenho usa a caixa sem reserva.
function caixaDoNo(n, reserva) {
  const temIP = n.ips && n.ips[0], sub = temIP ? larguraIP(n.ips[0], SUB_FONT) : textWidth(linhaNoMapa(n), SUB_FONT);
  const meia = Math.max(NODE_R + 7, textWidth(nomeNoMapa(n), NAME_FONT) / 2 + 2, sub / 2 + 2);
  const c = { l: meia, r: Math.max(meia, NODE_R + 17), t: NODE_R + 7, b: NODE_R + (sub ? 41 : 26) };
  const qtd = containersDe(servers.find(s => s.id === n.id)).length;
  if (qtd) {
    c.l = Math.max(c.l, NODE_R - 10 + larguraDoSelo(reserva ? Math.max(qtd, 100) : qtd) + 1);
    if (map.ctrOpen.has(n.id)) for (const { a, rad } of pontosDoLeque(reserva ? lequeComReserva(qtd) : Math.min(qtd, CTR_MAX + 1))) {
      const x = Math.cos(a) * rad, y = Math.sin(a) * rad, raio = CTR_R + 2;
      c.l = Math.max(c.l, raio - x); c.r = Math.max(c.r, raio + x); c.t = Math.max(c.t, raio - y);
    }
  }
  return c;
}

// Margem de um nó dentro de uma rede ou quadro: a de sempre, ou mais, se o que ele desenha avançar além dela.
// Em cima cabem as duas linhas do título da rede.
const margem = c => ({ l: Math.max(90, c.l + 16), r: Math.max(90, c.r + 16), t: Math.max(82, c.t + 52), b: Math.max(90, c.b + 16) });

const noLugar = (c, p) => ({ x0: p.x - c.l, y0: p.y - c.t, x1: p.x + c.r, y1: p.y + c.b });
const andar = (r, dx, dy) => ({ x0: r.x0 + dx, y0: r.y0 + dy, x1: r.x1 + dx, y1: r.y1 + dy });
const deslocar = (pos, dx, dy) => Object.fromEntries(Object.entries(pos).map(([id, p]) => [id, { x: p.x + dx, y: p.y + dy }]));
const unir = l => l.length ? { x0: Math.min(...l.map(r => r.x0)), y0: Math.min(...l.map(r => r.y0)), x1: Math.max(...l.map(r => r.x1)), y1: Math.max(...l.map(r => r.y1)) } : null;
const cruzam = (a, b) => a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;

// Retângulo da área de uma rede: envolve os membros com folga e nunca é mais estreito que o próprio título.
function areaDaRede(g, membros, pos, caixa) {
  const l = membros.filter(n => pos[n.id]);
  if (!l.length) return null;
  const r = unir(l.map(n => noLugar(margem(caixa(n)), pos[n.id])));
  const xs = l.map(n => pos[n.id].x), meio = (Math.min(...xs) + Math.max(...xs)) / 2;
  const tipo = (GROUP_KIND[g.kind] || '').toUpperCase();
  const linha = textWidth(tipo + (g.cidr ? '  ·  ' : ''), '10px ' + NOTE_FONT) + (tipo.length + 5) * 0.6 + (g.cidr ? larguraIP(g.cidr, SUB_FONT) : 0);
  const meia = Math.max(180, textWidth(g.name, '700 13px ' + NOTE_FONT) + g.name.length * 0.2 + 32, linha + 32) / 2;
  return { x0: Math.min(r.x0, meio - meia), y0: r.y0, x1: Math.max(r.x1, meio + meia), y1: r.y1 };
}

// As medidas (com reserva) que os cálculos de posição recebem; a caixa de cada nó é medida uma vez só.
function medidasDoMapa(groups) {
  const feitas = new Map(), porId = new Map(groups.map(g => [g.id, g]));
  const caixa = n => feitas.get(n.id) || feitas.set(n.id, caixaDoNo(n, true)).get(n.id);
  return { caixa, area: (gid, membros, pos) => areaDaRede(porId.get(gid), membros, pos, caixa) };
}

// Posição de cada coluna (ou linha) de uma grade cujas células têm caixas diferentes: a distância entre duas
// vizinhas é a mínima de sempre (CW/RH) ou, se não couber, a soma do que cada uma ocupa mais a folga.
function passos(celulas, eixo, antes, depois, minimo, folga) {
  const A = [], D = [], n = celulas.length ? Math.max(...celulas.map(k => k[eixo])) + 1 : 0;
  celulas.forEach(k => { A[k[eixo]] = Math.max(A[k[eixo]] || 0, k.caixa[antes]); D[k[eixo]] = Math.max(D[k[eixo]] || 0, k.caixa[depois]); });
  const at = n ? [0] : [];
  for (let i = 1; i < n; i++) {
    at[i] = at[i - 1] + minimo;
    for (let j = i - 1; j >= 0 && A[i] !== undefined; j--) if (D[j] !== undefined) at[i] = Math.max(at[i], Math.ceil(at[j] + D[j] + A[i] + folga));
  }
  return at;
}

function drawMap() {
  if (!map.data) return;
  const { nodes, groups, edges } = model();
  autoLayout(nodes, groups, edges);
  const visible = n => (map.net === '' || (map.net === '-' ? !n.group : n.group === map.net)) &&
    (!map.search || [n.name, ...(n.ips || []), ...((servers.find(s => s.id === n.id) || {}).tags || [])].join(' ').toLowerCase().includes(map.search));
  const shown = new Set([...nodes.values()].filter(visible).map(n => n.id));

  const svg = sv('svg', { class: 'map-svg' + (map.linking ? ' linking' : ''), role: 'application', 'aria-label': 'Mapa da infraestrutura' },
    sv('defs', null,
      sv('marker', { id: 'arr', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' }, sv('path', { d: 'M0 0L10 5L0 10z', fill: 'context-stroke' })),
      sv('pattern', { id: 'grid', width: 32, height: 32, patternUnits: 'userSpaceOnUse' }, sv('path', { d: 'M32 0H0V32', fill: 'none', class: 'grid-line' }))));
  const world = sv('g', { class: 'world' });
  svg.append(sv('rect', { x: -1e5, y: -1e5, width: 2e5, height: 2e5, fill: 'url(#grid)', class: 'grid-bg' }), world);
  map.shown = shown;

  // Quadros: o fundo de tudo (atrás das redes, ligações e nós).
  notesOf().forEach(nt => world.append(drawNote(nt)));

  // Áreas das redes: retângulo que envolve os nós de cada rede.
  groups.forEach(g => {
    const members = [...nodes.values()].filter(n => n.group === g.id && shown.has(n.id));
    const r = areaDaRede(g, members, map.pos, n => caixaDoNo(n));
    if (!r) return;
    const { x0: x, y0: y } = r, w = r.x1 - r.x0, hh = r.y1 - r.y0;
    world.append(sv('g', { class: 'zone', style: '--zone:' + g.color },
      sv('rect', { x, y, width: w, height: hh, rx: 18 }),
      sv('text', { x: x + 16, y: y + 24, class: 'zone-name' }, g.name),
      sv('text', { x: x + 16, y: y + 40, class: 'zone-kind' }, (GROUP_KIND[g.kind] || '').toUpperCase(),
        g.cidr ? [sv('tspan', null, '  ·  '), sv('tspan', { class: 'zone-cidr ip', 'data-ip': g.cidr }, showIPs ? g.cidr : ipMask(g.cidr))] : null)));
  });

  // Ligações
  const pair = new Map();
  edges.filter(e => shown.has(e.from) && shown.has(e.to)).forEach(e => {
    const a = map.pos[e.from], b = map.pos[e.to];
    const pk = [e.from, e.to].sort().join('|'), k = pair.get(pk) || 0; pair.set(pk, k + 1);
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const bend = (k % 2 ? -1 : 1) * (18 + Math.floor(k / 2) * 44) * (e.from < e.to ? 1 : -1);
    const sx = a.x + dx / len * (NODE_R + 4), sy = a.y + dy / len * (NODE_R + 4), ex = b.x - dx / len * (NODE_R + 8), ey = b.y - dy / len * (NODE_R + 8);
    const cx = (sx + ex) / 2 - dy / len * bend, cy = (sy + ey) / 2 + dx / len * bend;
    const t = [0.5, 0.34, 0.66, 0.24, 0.76][k % 5], u = 1 - t;
    const mx = u * u * sx + 2 * u * t * cx + t * t * ex, my = u * u * sy + 2 * u * t * cy + t * t * ey;
    const color = SVC_COLOR[e.kind] || SVC_COLOR.app;
    const label = e.manual ? (e.label || e.service) + (e.label ? '' : '') : e.service.replace(/ \((\d+)\)$/, ' $1');
    const sub = (e.protocol || 'tcp').toUpperCase() + ' ' + e.port;
    const lw = Math.max(label.length, sub.length) * 6.6 + 40;
    const g = sv('g', { class: 'link' + (e.external ? ' ext' : '') + (e.manual ? ' manual' : ''), style: 'color:' + color, tabindex: 0, role: 'button',
      'aria-label': label + ', ' + sub + (e.manual ? ' (manual)' : ' (detectada)') },
      sv('title', null, (e.manual ? 'Conexão cadastrada' : 'Conexão detectada pelo agente') + (e.external ? ' · pela internet' : '') + ' · ' + sub + (e.process ? ' · ' + e.process : '') + (e.count ? ' · ' + e.count + ' conexão(ões)' : '')),
      sv('path', { d: `M${sx},${sy} Q${cx},${cy} ${ex},${ey}`, class: 'link-hit' }),
      sv('path', { d: `M${sx},${sy} Q${cx},${cy} ${ex},${ey}`, class: 'link-line', stroke: color, 'marker-end': 'url(#arr)' }),
      e.auto && !e.external ? sv('circle', { r: 2.6, class: 'pulse', fill: color }, sv('animateMotion', { dur: '2.4s', repeatCount: 'indefinite', path: `M${sx},${sy} Q${cx},${cy} ${ex},${ey}` })) : null,
      sv('rect', { x: mx - lw / 2, y: my - 17, width: lw, height: 34, rx: 9, class: 'link-tag' }),
      svIcon(e.kind, mx - lw / 2 + 15, my, 15, color),
      sv('text', { x: mx - lw / 2 + 28, y: my - 3, class: 'link-name' }, label),
      sv('text', { x: mx - lw / 2 + 28, y: my + 11, class: 'link-sub' }, sub));
    const openLink = () => linkInfo(e, nodes);
    g.addEventListener('click', ev => { ev.stopPropagation(); openLink(); });
    g.addEventListener('keydown', ev => { if (ev.key === 'Enter') openLink(); });
    world.append(g);
  });

  // Nós (as órbitas vão numa camada por cima, para o clique não cair no nó vizinho)
  const orbits = sv('g');
  const stColor = { online: 'var(--ok)', offline: 'var(--bad)', pending: 'var(--warn)', no_agent: 'var(--muted)' };
  [...nodes.values()].filter(n => shown.has(n.id)).forEach(n => {
    const p = map.pos[n.id], s = servers.find(x => x.id === n.id);
    const ring = n.type === 'server' ? stColor[n.status] : n.type === 'service' ? (SVC_COLOR[n.kind] || 'var(--accent)') : 'var(--line)';
    const score = s && s.score ? s.score.value : null;
    const g = sv('g', { class: 'mnode ' + n.type + (map.selected === n.id ? ' sel' : '') + (map.linking && map.linking.from === n.id ? ' from' : ''),
      transform: `translate(${p.x},${p.y})`, tabindex: 0, role: 'button', 'data-fk': 'n:' + n.id, 'aria-label': n.name + (n.status ? ', ' + STATUS[n.status] : '') },
      sv('title', null, n.type === 'ghost' ? 'Máquina vista na rede, não cadastrada' : n.name),
      sv('circle', { r: NODE_R + 6, class: 'halo' }),
      n.type === 'service' ? sv('rect', { x: -NODE_R, y: -NODE_R, width: NODE_R * 2, height: NODE_R * 2, rx: 14, class: 'body', style: 'stroke:' + ring })
        : sv('circle', { r: NODE_R, class: 'body', style: 'stroke:' + ring }),
      svIcon(n.type === 'server' ? 'server' : n.type === 'ghost' ? 'unknown' : n.kind, 0, 0, 26, n.type === 'ghost' ? 'var(--muted)' : 'var(--text)'),
      n.type === 'server' && n.status === 'online' ? sv('circle', { cx: 22, cy: -22, r: 5, class: 'live' }) : null,
      score != null ? sv('g', { class: 'badge ' + scoreClass(score) }, sv('rect', { x: 14, y: 14, width: 28, height: 18, rx: 9 }), sv('text', { x: 28, y: 27 }, score)) : null,
      sv('text', { y: NODE_R + 20, class: 'mname' }, nomeNoMapa(n)),
      n.ips && n.ips[0] ? sv('text', { y: NODE_R + 35, class: 'mip ip', 'data-ip': n.ips[0] }, showIPs ? n.ips[0] : ipMask(n.ips[0]))
        : linhaNoMapa(n) ? sv('text', { y: NODE_R + 35, class: 'mip' }, linhaNoMapa(n)) : null);
    makeDraggable(g, n, svg);
    g.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); nodeClick(n); } });
    world.append(g);
    const cs = containersDe(s);
    if (cs.length) g.orbit = drawOrbit(orbits, n, s, p, cs);
  });
  world.append(orbits);

  const empty = !nodes.size ? h('div', { class: 'map-empty' }, h('h2', null, 'Nenhum servidor ainda'),
    h('p', null, 'Cadastre o primeiro servidor: o painel testa o acesso antes de salvar e instala o agente, que descobre a rede sozinho.'),
    h('button', { class: 'btn primary', onclick: () => serverForm() }, '+ Novo servidor')) : null;
  const zoomBar = h('div', { class: 'zoom-bar' },
    h('button', { class: 'btn small', title: 'Aproximar', 'aria-label': 'Aproximar', onclick: () => zoomBy(1 / 1.25) }, '+'),
    h('button', { class: 'btn small', title: 'Afastar', 'aria-label': 'Afastar', onclick: () => zoomBy(1.25) }, '−'),
    h('button', { class: 'btn small', title: 'Encaixar tudo', 'aria-label': 'Encaixar tudo', onclick: () => fitView(true) }, '⤢'));
  const tidyBar = h('div', { class: 'tidy-bar' },
    menuOrganizar(),
    map.undoPos ? h('button', { class: 'btn small', type: 'button', title: 'Voltar às posições de antes', onclick: () => undoOrganize() }, 'Desfazer') : null);
  const legend = h('div', { class: 'legend' },
    h('span', null, h('i', { class: 'lg l-auto' }), 'detectada pelo agente'),
    h('span', null, h('i', { class: 'lg l-manual' }), 'cadastrada'),
    h('span', null, h('i', { class: 'lg l-ext' }), 'pela internet'),
    h('span', null, 'Arraste para mover · roda do mouse: zoom'));
  fill(map.el.stage, svg, zoomBar, tidyBar, legend, empty);
  map.svg = svg; map.world = world;
  if (!map.view) fitView(false); else applyView();
  enablePanZoom(svg);
}

// Botão "Organizar" com as três formas de arrumar. O aberto fica em map.menuOrg e cada botão tem data-fk:
// o redesenho do refresh não fecha o menu nem perde o foco.
function menuOrganizar() {
  const item = (modo, nome, dica) => h('button', { role: 'menuitem', type: 'button', title: dica, 'data-fk': 'org:' + modo,
    onclick: () => { closeMenus(); organizar(modo); } }, nome);
  const lista = h('div', { class: 'menu-list', role: 'menu', style: 'left:0;right:auto', onkeydown: e => {
    const passo = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
    if (!passo) return;
    e.preventDefault();
    const itens = [...lista.children];
    itens[(itens.indexOf(document.activeElement) + passo + itens.length) % itens.length].focus();
  } },
    item('tipo', 'Por tipo', 'Faixas por tipo, em ordem alfabética'),
    item('nome', 'Por nome', 'Uma grade só, em ordem alfabética'),
    item('alinhar', 'Alinhar colunas e linhas', 'Mantém a sua disposição e só endireita'));
  return h('div', { class: 'menu' + (map.menuOrg ? ' open' : '') },
    h('button', { class: 'btn small', type: 'button', title: 'Arrumar o mapa', 'aria-haspopup': 'menu', 'aria-expanded': String(!!map.menuOrg), 'data-fk': 'org', onclick: e => {
      const abrir = !map.menuOrg, btn = e.currentTarget;
      closeMenus();
      if (!abrir) return;
      map.menuOrg = true; btn.parentElement.classList.add('open'); btn.setAttribute('aria-expanded', 'true');
      lista.firstElementChild.focus();
    } }, 'Organizar ▾'),
    lista);
}

// Foco do teclado sobrevive aos redesenhos (refresh de 15 s, abrir/voltar de container):
// cada elemento clicável relevante tem data-fk; depois de redesenhar, o foco volta para ele.
function focusKey() { const el = document.activeElement; return el && el.dataset ? el.dataset.fk || null : null; }
function restoreFocus(k) {
  if (!k) return;
  const el = [...document.querySelectorAll('[data-fk]')].find(e => e.dataset.fk === k);
  if (el && document.activeElement !== el) el.focus({ preventScroll: true });
}

// ---------- vista (zoom/arraste do fundo) ----------

// O que está desenhado: cada nó com o espaço que ocupa, as áreas das redes e os quadros, mais uma beirada.
function bounds() {
  const nb = notesBounds(), { nodes, groups } = model(), nos = [...nodes.values()].filter(n => map.pos[n.id]);
  if (!nos.length) return nb || { x: 0, y: 0, w: 800, h: 500 };
  const caixa = n => caixaDoNo(n), M = 40;
  const r = unir([...nos.map(n => noLugar(margem(caixa(n)), map.pos[n.id])), ...groups.map(g => areaDaRede(g, nos.filter(n => n.group === g.id), map.pos, caixa)).filter(Boolean)]);
  const t = unir([{ x0: r.x0 - M, y0: r.y0 - M, x1: r.x1 + M, y1: r.y1 + M }, ...(nb ? [{ x0: nb.x, y0: nb.y, x1: nb.x + nb.w, y1: nb.y + nb.h }] : [])]);
  return { x: t.x0, y: t.y0, w: t.x1 - t.x0, h: t.y1 - t.y0 };
}
function fitView(animate) {
  const r = map.el.stage.getBoundingClientRect(), b = bounds();
  // a faixa dos botões, em cima, e a da legenda, embaixo, ficam livres: elas são desenhadas por cima do mapa
  const faixa = cls => { const el = map.el.stage.querySelector(cls); return el && el.offsetHeight ? el.offsetHeight + 14 : 0; };
  const topo = faixa('.tidy-bar'), alt = Math.max(100, r.height - topo - faixa('.legend'));
  const k = Math.min(r.width / b.w, alt / b.h, 1.4);
  map.view = { k, x: r.width / 2 - (b.x + b.w / 2) * k, y: topo + alt / 2 - (b.y + b.h / 2) * k };
  applyView(animate);
}
function applyView(animate) {
  if (!map.world) return;
  map.world.style.transition = animate ? 'transform .25s ease' : '';
  map.world.setAttribute('transform', `translate(${map.view.x},${map.view.y}) scale(${map.view.k})`);
  map.svg.querySelector('.grid-bg').setAttribute('transform', `translate(${map.view.x % (32 * map.view.k)},${map.view.y % (32 * map.view.k)}) scale(${map.view.k})`);
}
function zoomBy(f, cx, cy) {
  const r = map.el.stage.getBoundingClientRect(); cx = cx ?? r.width / 2; cy = cy ?? r.height / 2;
  const k = Math.min(3, Math.max(0.2, map.view.k / f));
  map.view.x = cx - (cx - map.view.x) * k / map.view.k; map.view.y = cy - (cy - map.view.y) * k / map.view.k; map.view.k = k;
  applyView();
}
// Arrastar o fundo move a vista; um clique sem arrastar no fundo fecha o painel lateral.
// Os nós tratam o próprio pointerdown (makeDraggable), por isso o fundo os ignora.
function enablePanZoom(svg) {
  svg.addEventListener('wheel', e => { e.preventDefault(); const r = svg.getBoundingClientRect(); zoomBy(e.deltaY > 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top); }, { passive: false });
  let pan = null;
  svg.addEventListener('pointerdown', e => {
    if (e.target.closest('.mnode, .link, .cnode, .ctr-badge, .note')) return;
    pan = { x: e.clientX, y: e.clientY, vx: map.view.x, vy: map.view.y, moved: false }; svg.setPointerCapture(e.pointerId); svg.classList.add('panning');
  });
  svg.addEventListener('pointermove', e => {
    if (!pan) return;
    if (Math.abs(e.clientX - pan.x) + Math.abs(e.clientY - pan.y) > 3) pan.moved = true;
    map.view.x = pan.vx + e.clientX - pan.x; map.view.y = pan.vy + e.clientY - pan.y; applyView();
  });
  const end = () => { if (pan && !pan.moved && !map.linking) { map.selected = null; drawSide(); drawMap(); } pan = null; svg.classList.remove('panning'); };
  svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', () => { pan = null; svg.classList.remove('panning'); });
}

// ---------- arrastar nós ----------

let posTimer = null;
// Arrastar um nó: abaixo de 4 px conta como clique (abre o painel / escolhe o lado da conexão).
// As posições arrastadas são gravadas em lote 600 ms depois de soltar.
function makeDraggable(g, n, svg) {
  g.addEventListener('pointerdown', e => {
    e.stopPropagation();
    if (e.button) return;
    const start = { x: e.clientX, y: e.clientY, px: map.pos[n.id].x, py: map.pos[n.id].y };
    let moved = false;
    gesto(g, e, ev => {
      const dx = (ev.clientX - start.x) / map.view.k, dy = (ev.clientY - start.y) / map.view.k;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 4) return;
      moved = true;
      map.pos[n.id] = { x: Math.round(start.px + dx), y: Math.round(start.py + dy) };
      g.setAttribute('transform', `translate(${map.pos[n.id].x},${map.pos[n.id].y})`);
      if (g.orbit) g.orbit.setAttribute('transform', `translate(${map.pos[n.id].x - start.px},${map.pos[n.id].y - start.py})`);
      g.classList.add('dragging');
    }, ev => {
      if (ev.type === 'pointercancel') { // o navegador tomou o gesto: o nó volta ao lugar
        if (moved) { map.pos[n.id] = { x: start.px, y: start.py }; drawMap(); }
        return;
      }
      if (!moved) { nodeClick(n); return; }
      map.dirtyPos[n.id] = map.pos[n.id]; map.pinned.add(n.id);
      drawMap();
      clearTimeout(posTimer);
      posTimer = setTimeout(savePositions, 600);
    });
  });
}
// Gesto de arrasto, contado como ocupado desde o pointerdown até o fim (inclusive a gravação que fim()
// esperar). O fim é ouvido na janela: se um redesenho tirar o elemento no meio, o gesto termina assim mesmo.
function gesto(g, e, move, fim) {
  g.setPointerCapture(e.pointerId); // antes de ocupar: se o ponteiro já sumiu e isto falhar, o refresh não fica travado
  const livre = ocupar();
  const mv = ev => { if (ev.pointerId === e.pointerId) move(ev); };
  const up = async ev => {
    if (ev.pointerId !== e.pointerId) return;
    g.removeEventListener('pointermove', mv); removeEventListener('pointerup', up); removeEventListener('pointercancel', up);
    try { await fim(ev); } finally { livre(); }
  };
  g.addEventListener('pointermove', mv); addEventListener('pointerup', up); addEventListener('pointercancel', up);
}
async function undoOrganize() {
  const prev = map.undoPos, notes = map.undoNotes, free = map.undoFree || [];
  if (!prev) return;
  const body = { ...prev };
  free.forEach(id => { body[id] = { x: 0, y: 0, reset: true }; }); // voltam a ser arrumados sozinhos
  const cur = new Map(notesOf().map(n => [n.id, n]));
  const back = (notes || []).filter(o => cur.has(o.id)).map(o => ({ ...cur.get(o.id), x: o.x, y: o.y, w: o.w, h: o.h }));
  try { await gravar('PUT', '/api/canvas/layout', { pos: body, notes: back.map(noteGeo) }); }
  catch (e) { toast('Não consegui desfazer: ' + e.message, true); refresh(); return; }
  map.undoPos = null; map.undoNotes = null; map.undoFree = null;
  for (const [id, p] of Object.entries(prev)) { map.pos[id] = p; map.pinned.add(id); map.data.canvas.pos[id] = p; }
  free.forEach(id => { delete map.pos[id]; map.pinned.delete(id); delete map.data.canvas.pos[id]; });
  back.forEach(o => { const n = cur.get(o.id); n.x = o.x; n.y = o.y; n.w = o.w; n.h = o.h; });
  drawMap(); fitView(true);
}
async function savePositions() {
  const batch = map.dirtyPos; map.dirtyPos = {};
  if (!Object.keys(batch).length) return;
  const livre = ocupar();
  try { await api('PUT', '/api/canvas/pos', batch); } catch (e) { toast('Não salvei a posição: ' + e.message, true); Object.assign(map.dirtyPos, batch); }
  finally { livre(); }
}

// ---------- seleção e conexões ----------

function nodeClick(n) {
  if (map.linking) {
    if (!map.linking.from) { map.linking.from = n.id; setHint('Agora clique no destino (o serviço que recebe a conexão). Esc cancela.'); drawMap(); return; }
    if (map.linking.from === n.id) return;
    const from = map.linking.from; stopLinking(); linkModal(from, n.id); return;
  }
  map.selected = n.id; map.ctr = null; drawMap(); drawSide();
  // No celular o painel cobre a parte de baixo: traz o nó escolhido para cima, à vista.
  if (innerWidth <= 760 && map.view && map.pos[n.id]) {
    const r = map.el.stage.getBoundingClientRect();
    map.view.x = r.width / 2 - map.pos[n.id].x * map.view.k; map.view.y = r.height * 0.22 - map.pos[n.id].y * map.view.k;
    applyView(true);
  }
}
function startLinking(from) {
  map.linking = { from: from || null };
  setHint(from ? 'Clique no destino (o serviço que recebe a conexão). Esc cancela.' : 'Clique na origem da conexão (quem conecta). Esc cancela.');
  drawMap();
}
function stopLinking() { map.linking = null; setHint(''); drawMap(); }
function setHint(t) {
  const el = document.querySelector('.linkhint'); if (!el) return;
  el.hidden = !t; fill(el, t, t ? h('button', { class: 'btn small', onclick: stopLinking }, 'Cancelar') : null);
}
const nodeName = id => { const n = map.data && model().nodes.get(id); return n ? (n.type === 'ghost' ? (n.ips[0] || id) : n.name) : id; };

function linkModal(from, to) {
  const port = h('input', { type: 'number', min: 1, max: 65535, required: true, placeholder: 'ex.: 5432' });
  const proto = h('select', null, ['tcp', 'udp', 'http', 'https', 'grpc', 'ws', 'postgresql', 'mysql', 'redis', 'mongodb', 'amqp', 'kafka', 'ssh'].map(p => h('option', { value: p }, p.toUpperCase())));
  const label = h('input', { type: 'text', maxlength: 40, placeholder: 'opcional, ex.: API → banco' });
  proto.addEventListener('change', () => { if (!port.value && PROTO_PORT[proto.value]) port.value = PROTO_PORT[proto.value]; });
  const err = h('div', { class: 'error', hidden: true });
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    const p = ['postgresql', 'mysql', 'redis', 'mongodb', 'amqp', 'kafka', 'ssh'].includes(proto.value) ? 'tcp' : proto.value;
    try {
      await gravar('POST', '/api/canvas/links', { from, to, port: +port.value, protocol: p, label: label.value || (p !== proto.value ? proto.value.toUpperCase() : '') });
      close(); toast('Conexão criada.'); refresh();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('p', null, h('b', null, nodeName(from)), ' → ', h('b', null, nodeName(to))),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Protocolo'), proto), h('label', { class: 'field' }, h('span', null, 'Porta de destino'), port)),
    h('label', { class: 'field' }, h('span', null, 'Rótulo'), label),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Só desenha e documenta a ligação no painel: nada é alterado nos servidores.'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, 'Criar conexão')));
  const close = modal('Nova conexão', form);
}

function linkInfo(e, nodes) {
  const del = e.manual ? h('button', { class: 'btn danger', onclick: async () => {
    if (!confirm('Apagar esta conexão do mapa?')) return;
    try { await gravar('DELETE', '/api/canvas/links/' + e.id.replace('lnk:', '')); close(); refresh(); } catch (ex) { toast(ex.message, true); }
  } }, 'Apagar conexão') : null;
  const close = modal('Conexão', h('div', null,
    h('table', null, h('tbody', null,
      h('tr', null, h('th', null, 'De'), h('td', null, nodeName(e.from))),
      h('tr', null, h('th', null, 'Para'), h('td', null, nodeName(e.to))),
      h('tr', null, h('th', null, 'Serviço'), h('td', null, icon2(e.kind), ' ', e.service)),
      h('tr', null, h('th', null, 'Protocolo e porta'), h('td', { class: 'mono' }, (e.protocol || 'tcp').toUpperCase() + ' ' + e.port)),
      h('tr', null, h('th', null, 'Origem'), h('td', null, e.manual ? 'cadastrada no painel' : 'detectada pelo agente' + (e.process ? ' (processo ' + e.process + ', ' + e.count + ' conexões abertas)' : ''))),
      h('tr', null, h('th', null, 'Caminho'), h('td', null, e.external ? 'pela internet (IP público)' : 'rede interna')))),
    h('div', { class: 'form-actions' }, del)));
}

// ---------- painel lateral ----------

function drawSide() {
  const side = map.el.side;
  if (!map.selected || !map.data) { side.classList.remove('open'); fill(side); return; }
  const { nodes, groups, edges } = model();
  const n = nodes.get(map.selected);
  if (!n) { map.selected = null; side.classList.remove('open'); return; }
  side.classList.add('open');
  const conns = edges.filter(e => e.from === n.id || e.to === n.id);
  const netSel = h('select', { 'aria-label': 'Rede deste nó', onchange: async e => {
    try { await gravar('PUT', '/api/canvas/node-net', { node: n.id, group: e.target.value }); map.pinned.delete(n.id); delete map.pos[n.id]; await gravar('PUT', '/api/canvas/pos', { [n.id]: { x: 0, y: 0, reset: true } }).catch(() => {}); refresh(); } catch (ex) { toast(ex.message, true); }
  } }, h('option', { value: '' }, '(rede descoberta / nenhuma)'), groups.filter(g => g.named).map(g => h('option', { value: g.id, selected: (map.data.canvas.node_net[n.id] || '') === g.id }, g.name)));
  const head = h('div', { class: 'side-head' },
    h('div', { class: 'side-icon ' + n.type }, svgIcon(n.type === 'server' ? 'server' : n.type === 'ghost' ? 'unknown' : n.kind)),
    h('div', { class: 'side-title' }, h('h2', null, n.type === 'ghost' ? 'Máquina não cadastrada' : n.name),
      h('div', { class: 'muted' }, n.type === 'server' ? 'Servidor' : n.type === 'service' ? KIND_LABEL[n.kind] || 'Serviço' : 'Vista na rede pelos agentes')),
    h('button', { class: 'x', 'aria-label': 'Fechar painel', onclick: () => { map.selected = null; drawSide(); drawMap(); } }, '×'));
  const connList = h('div', { class: 'side-sec' }, h('h4', null, 'Conexões (' + conns.length + ')'),
    conns.length ? h('ul', { class: 'conn-list' }, conns.map(e => h('li', { onclick: () => linkInfo(e, nodes) },
      icon2(e.kind), h('span', null, h('b', null, e.service), h('small', { class: 'muted' }, e.from === n.id ? ' → ' + nodeName(e.to) : ' ← ' + nodeName(e.from))),
      h('small', { class: 'mono' }, (e.protocol || 'tcp').toUpperCase() + ' ' + e.port + (e.manual ? ' · manual' : ''))))) : h('p', { class: 'muted' }, 'Nenhuma conexão.'),
    n.type !== 'ghost' ? h('button', { class: 'btn small', onclick: () => startLinking(n.id) }, '+ Conectar a outro nó') : null);
  const netBlock = n.type !== 'ghost' ? h('div', { class: 'side-sec' }, h('h4', null, 'Rede'), netSel) : null;

  if (n.type === 'server') {
    const s = servers.find(x => x.id === n.id);
    const c = map.ctr && s && s.report ? s.report.docker.containers.find(x => x.name === map.ctr) : null;
    if (c) { fill(side, containerSide(s, c)); applyIPs(); return; }
    map.ctr = null;
    fill(side, head, s ? serverSide(s) : null, connList, netBlock);
  } else if (n.type === 'service') {
    const sv0 = n.svc;
    fill(side, head,
      h('div', { class: 'side-sec' }, h('table', null, h('tbody', null,
        sv0.host ? h('tr', null, h('th', null, 'Endereço'), h('td', { class: 'mono' }, ip(sv0.host), sv0.port ? ':' + sv0.port : '')) : null,
        h('tr', null, h('th', null, 'Tipo'), h('td', null, KIND_LABEL[sv0.kind] || sv0.kind)),
        sv0.notes ? h('tr', null, h('th', null, 'Notas'), h('td', null, sv0.notes)) : null))),
      connList, netBlock,
      h('div', { class: 'side-actions' },
        h('button', { class: 'btn', onclick: () => serviceModal(sv0) }, 'Editar'),
        h('button', { class: 'btn danger', onclick: async () => {
          if (!confirm('Apagar o serviço "' + sv0.name + '" e as conexões dele?')) return;
          try { await gravar('DELETE', '/api/canvas/services/' + sv0.id.replace('svc:', '')); map.selected = null; refresh(); } catch (ex) { toast(ex.message, true); }
        } }, 'Apagar')));
  } else {
    fill(side, head,
      h('div', { class: 'side-sec' }, h('p', null, 'Endereço: ', h('span', { class: 'mono' }, ip(n.ips[0]))),
        h('p', { class: 'muted' }, 'Um dos seus servidores enxerga esta máquina na mesma rede privada, mas ela não está cadastrada no painel.'),
        h('button', { class: 'btn primary', onclick: () => serverForm(null, n.ips[0]) }, 'Cadastrar como servidor')),
      connList);
  }
  applyIPs();
}

const svgIcon = kind => { const el = icon('copy'); el.firstChild.setAttribute('d', SVC_ICONS[kind] || SVC_ICONS.app); el.setAttribute('width', 26); el.setAttribute('height', 26); return el; };

// O que o card mostrava, no painel lateral.
function serverSide(s) {
  const r = s.report;
  let statusText = STATUS[s.status], statusCls = s.status;
  if (s.status === 'no_agent' && s.reachable != null) {
    statusText += s.reachable ? ' · porta SSH responde' : ' · porta SSH não responde';
    statusCls = s.reachable ? 'no_agent' : 'offline';
  }
  const chips = [];
  if (r) {
    chips.push(h('span', { class: 'chip ' + (r.firewall.active ? 'good' : 'badc') }, r.firewall.active ? '✓ Firewall ' + r.firewall.kind : '✗ Sem firewall'));
    chips.push(h('span', { class: 'chip ' + (r.fail2ban.active ? 'good' : 'badc') }, r.fail2ban.active ? '✓ Fail2ban' : '✗ Sem fail2ban'));
    if (r.docker.installed) {
      const up = r.docker.containers.filter(c => c.state === 'running').length;
      chips.push(h('span', { class: 'chip' }, r.docker.running ? 'Docker ' + up + '/' + r.docker.containers.length : 'Docker parado'));
    }
    if (r.updates.security > 0) chips.push(h('button', { class: 'chip badc', type: 'button', 'data-fk': 'upd:' + s.id, title: 'Ver e aplicar as atualizações de segurança', onclick: () => updatesModal(s) }, r.updates.security + ' atualiz. de segurança ›'));
    if (r.updates.reboot_required) chips.push(h('span', { class: 'chip warnc', title: 'Alguma atualização (kernel, bibliotecas) só vale depois de reiniciar o servidor. O painel não reinicia sozinho.' }, 'Reinício pendente'));
  }
  s.tags.forEach(t => chips.push(h('span', { class: 'chip tag' }, '#' + t)));
  const ll = s.last_login;
  return h('div', null,
    h('div', { class: 'side-sec' },
      h('div', { class: 'side-status' }, h('span', { class: 'status ' + statusCls }, h('i', { class: 'dot' }), statusText),
        s.score ? h('button', { class: 'score ' + scoreClass(s.score.value), title: 'Ver o que compõe a nota', onclick: () => detailModal(s.id, 'seg') },
          h('b', null, s.score.value), h('small', null, 'segurança')) : null),
      h('div', { class: 'addr' }, h('span', { class: 'mono muted' }, s.user + '@', ip(s.host), ':' + s.port),
        iconCopy('copy', 'Copiar comando SSH', () => 'ssh -p ' + s.port + ' ' + s.user + '@' + s.host),
        s.has_password || s.has_key ? iconCopy('key', s.has_password ? 'Copiar senha' : 'Copiar chave privada', async () => {
          const c = await getSecrets(s, 'copy'); return c && (c.password || c.private_key);
        }) : null),
      r ? h('div', { class: 'muted', style: 'font-size:12.5px;margin-top:4px' }, r.host.os + ' · ligado há ' + uptime(r.host.uptime_sec)) : null),
    r ? h('div', { class: 'side-sec meters' },
      meter('CPU', r.cpu_pct), meter('Memória', r.mem_total_mb ? 100 * r.mem_used_mb / r.mem_total_mb : 0), meter('Disco /', r.disk_total_gb ? 100 * r.disk_used_gb / r.disk_total_gb : 0)) : null,
    !r && s.status === 'pending' ? h('div', { class: 'note' }, 'Agente instalado; aguardando o primeiro envio (até 1 minuto).') : null,
    !r && s.status === 'no_agent' ? h('div', { class: 'note' }, 'Sem agente: sem indicadores, logins nem rede. ', h('button', { class: 'btn small', onclick: e => installAgent(s, e.target) }, 'Instalar agente')) : null,
    chips.length ? h('div', { class: 'side-sec chips' }, chips) : null,
    r && r.docker.installed ? containersSec(s, r.docker) : null,
    r && r.docker.swarm && r.docker.swarm.role === 'manager' ? swarmSec(s, r.docker.swarm) : null,
    r && r.kube && r.kube.installed ? kubeSec(s, r.kube) : null,
    h('div', { class: 'side-sec access' },
      h('div', null, h('b', null, 'Último login SSH: '), ll ? [timeEl(ll.time), ' — ', h('span', { class: 'mono' }, ll.user + ' de ', ip(ll.ip))] : h('span', { class: 'muted' }, s.agent ? 'nenhum registrado' : 'requer agente')),
      h('div', null, h('b', null, 'Pelo painel: '), s.last_panel_access ? timeEl(s.last_panel_access) : h('span', { class: 'muted' }, 'nunca'))),
    h('div', { class: 'side-actions' },
      h('button', { class: 'btn', onclick: () => terminalModal(s, 'shell') }, 'Terminal'),
      h('button', { class: 'btn', onclick: () => terminalModal(s, 'htop') }, 'htop'),
      h('button', { class: 'btn', onclick: () => detailModal(s.id) }, 'Detalhes'),
      h('button', { class: 'btn', onclick: () => serverForm(s) }, 'Editar')));
}

// ---------- containers ----------

// Atributos de um elemento clicável que não é <button>: foco pelo teclado, Enter e Espaço.
const clickable = fn => ({ role: 'button', tabindex: 0, onclick: fn,
  onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } } });
const CTR_STATE = { running: 'rodando', exited: 'parado', paused: 'pausado', restarting: 'reiniciando', created: 'criado', dead: 'morto', removing: 'removendo' };
const CTR_HEALTH = { healthy: 'saudável', unhealthy: 'com falha', starting: 'iniciando' };
// Cor do status: vermelho com falha no healthcheck, amarelo pausado/reiniciando, verde rodando, cinza o resto.
const ctrColor = c => c.health === 'unhealthy' ? 'var(--bad)' : c.state === 'paused' || c.state === 'restarting' || c.health === 'starting' ? 'var(--warn)'
  : c.state === 'running' ? 'var(--ok)' : 'var(--muted)';
const ctrGroup = c => c.stack ? 'Stack · ' + c.stack : c.project ? 'Compose · ' + c.project : 'Avulsos';
const ctrRank = c => (c.stack ? 0 : c.project ? 1 : 2);
const ctrSort = (a, b) => ctrRank(a) - ctrRank(b) || ctrGroup(a).localeCompare(ctrGroup(b)) || a.name.localeCompare(b.name);
const shortImage = img => (img || '').split('@')[0].split('/').pop();
const fmtMB = mb => mb >= 1024 ? (mb / 1024).toFixed(1).replace('.', ',') + ' GB' : Math.round(mb) + ' MB';
// O JSON omite zeros; mem_limit_mb presente indica que o docker stats respondeu.
const ctrUse = c => c.mem_limit_mb ? (c.cpu_pct || 0).toFixed(1).replace('.', ',') + '% · ' + fmtMB(c.mem_mb || 0) : '';

function openContainer(s, name) {
  map.selected = s.id; map.ctr = name; drawMap(); drawSide();
  restoreFocus('back:' + s.id);
}

// Seção "Containers (N)" do painel do servidor: grupos por stack → compose → avulsos.
function containersSec(s, d) {
  const total = d.containers.length + (d.truncated || 0);
  const list = h('div');
  const draw = () => {
    const q = d.containers.length > 8 ? map.ctrSearch.toLowerCase() : ''; // sem campo, sem filtro (a busca é global)
    const shown = d.containers.filter(c => !q || [c.name, c.image, c.stack, c.project, c.service].join(' ').toLowerCase().includes(q)).sort(ctrSort);
    const groups = new Map();
    shown.forEach(c => (groups.get(ctrGroup(c)) || groups.set(ctrGroup(c), []).get(ctrGroup(c))).push(c));
    fill(list, !shown.length ? h('p', { class: 'muted' }, q ? 'Nenhum container com esse nome.' : 'Nenhum container.') : [...groups].map(([g, cs]) => {
      const key = s.id + '|' + g, open = q || !map.ctrFold.has(key);
      const up = cs.filter(c => c.state === 'running').length;
      return h('div', { class: 'ctr-group' },
        h('button', { class: 'ctr-ghead', type: 'button', 'aria-expanded': String(!!open), onclick: () => { map.ctrFold.has(key) ? map.ctrFold.delete(key) : map.ctrFold.add(key); draw(); } },
          h('span', { class: 'fold', 'aria-hidden': 'true' }, open ? '▾' : '▸'), h('span', null, g), h('small', null, up + '/' + cs.length)),
        open ? h('ul', { class: 'conn-list ctr-list' }, cs.map(c => h('li', { ...clickable(() => openContainer(s, c.name)), 'data-fk': 'c:' + s.id + ':' + c.name,
          'aria-label': c.name + ', ' + (CTR_STATE[c.state] || c.state) + (c.health ? ', ' + (CTR_HEALTH[c.health] || c.health) : '') },
          h('i', { class: 'dot', style: 'background:' + ctrColor(c), 'aria-hidden': 'true' }),
          h('span', null, h('b', null, c.name), h('small', { class: 'muted' }, ' ', ip(shortImage(c.image)))),
          h('small', { class: 'mono' }, ctrUse(c))))) : null);
    }));
  };
  draw();
  const imgs = d.images || [];
  const prot = (s.docker_protected || []).length;
  return h('div', { class: 'side-sec' },
    h('div', { class: 'ctr-head' }, h('h4', null, 'Containers (' + total + ')'),
      h('button', { class: 'switch' + (s.docker_manage ? ' on' : ''), type: 'button', role: 'switch', 'aria-checked': String(!!s.docker_manage),
        'data-fk': 'sw:' + s.id, onclick: () => toggleManage(s) }, h('i', { 'aria-hidden': 'true' }), 'Gerenciar containers: ' + (s.docker_manage ? 'ligado' : 'desligado')),
      h('button', { class: 'linkbtn', type: 'button', 'data-fk': 'prot:' + s.id, onclick: () => protectedModal(s) }, 'Protegidos (' + prot + ')')),
    !s.docker_manage ? h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Ligue para poder iniciar, parar e reiniciar containers.') : null,
    !d.running ? h('p', { class: 'bad' }, 'Docker instalado, mas o serviço não respondeu.') : null,
    d.containers.length > 8 ? h('input', { type: 'search', class: 'ctr-search', placeholder: 'Buscar container…', 'aria-label': 'Buscar container',
      value: map.ctrSearch, oninput: e => { map.ctrSearch = e.target.value; draw(); } }) : null,
    list,
    d.truncated ? h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Mostrando ' + d.containers.length + ' de ' + total + '.') : null,
    h('div', { class: 'side-actions', style: 'padding:6px 0 0' },
      imgs.length || s.docker_manage ? h('button', { class: 'btn small', onclick: () => imagesModal(s) }, 'Imagens (' + (imgs.length + (d.images_truncated || 0)) + ')') : null,
      d.running ? h('button', { class: 'btn small', onclick: () => terminalModal(s, 'docker-stats') }, 'Uso ao vivo') : null,
      s.docker_manage && d.running ? h('button', { class: 'btn small', 'data-fk': 'newctr:' + s.id, onclick: () => newContainerModal(s) }, 'Novo container') : null,
      s.docker_manage && d.running ? h('button', { class: 'btn small', 'data-fk': 'newstack:' + s.id, onclick: () => newStackModal(s, d) }, 'Nova stack') : null));
}

// Container a partir de imagem: nome, imagem, portas (padrão só 127.0.0.1), variáveis, reinício, rede.
function newContainerModal(s) {
  const inp = (ph, lbl) => h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: ph, 'aria-label': lbl });
  const name = inp('ex.: meu-app', 'Nome'), image = inp('ex.: nginx:1.27', 'Imagem'), net = inp('vazio = rede padrão', 'Rede');
  const restart = h('select', { 'aria-label': 'Reinício' }, ['unless-stopped', 'always', 'on-failure', 'no'].map(v => h('option', { value: v }, v)));
  const ports = h('textarea', { rows: 3, placeholder: '8080:80\n0.0.0.0:53:53/udp', 'aria-label': 'Portas', spellcheck: 'false' });
  const env = h('textarea', { rows: 4, placeholder: 'NOME=valor (uma por linha; aspas e espaços fazem parte do valor; # comenta)', 'aria-label': 'Variáveis', spellcheck: 'false' });
  const err = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, 'Criar container');
  const parse = () => {
    const pp = ports.value.split(/\r?\n/).map(l => l.trim()).filter(Boolean).map(l => {
      const m = l.match(/^(?:(0\.0\.0\.0|127\.0\.0\.1):)?(\d{1,5}):(\d{1,5})(?:\/(tcp|udp))?$/);
      if (!m) throw new Error('Porta inválida: "' + l + '". Use host:container, com 0.0.0.0: na frente para abrir para fora.');
      return { host: +m[2], container: +m[3], proto: m[4] || 'tcp', public: m[1] === '0.0.0.0' };
    });
    const ev = {};
    env.value.split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith('#')).forEach(l => {
      const i = l.indexOf('='), k = l.slice(0, i).trim();
      if (i < 1 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) throw new Error('Variável inválida: "' + l.slice(0, 40) + '". Use NOME=valor.');
      ev[k] = l.slice(i + 1);
    });
    return { name: name.value.trim(), image: image.value.trim(), ports: pp, env: ev, restart: restart.value, network: net.value.trim() };
  };
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); fill(err);
    let body;
    try { body = parse(); } catch (ex) { fill(err, h('div', { class: 'error' }, ex.message)); return; }
    if (!body.name || !body.image) { fill(err, h('div', { class: 'error' }, 'Informe nome e imagem.')); return; }
    const pub = body.ports.filter(p => p.public).map(p => p.host);
    const pw = await askPassword('Criar ' + body.name, 'Cria e inicia o container ' + body.name + ' (' + body.image + ') em ' + s.name + ' (baixa a imagem se faltar).' +
      (pub.length ? ' Atenção: porta(s) ' + pub.join(', ') + ' abertas para fora.' : '') + ' Confirme a senha do painel.');
    if (pw == null) { btn.focus(); return; }
    btn.disabled = true; btn.textContent = 'Criando…';
    try {
      await api('POST', '/api/servers/' + s.id + '/containers/create', Object.assign({ password: pw }, body));
      close(); toast('Container ' + body.name + ' criado.');
      reloadLive(s).then(() => { drawSide(); drawMap(); });
    } catch (ex) {
      if (!err.isConnected) { toast(ex.message, true); return; }
      fill(err, h('div', { class: 'error' }, ex.message)); btn.disabled = false; btn.textContent = 'Criar container'; btn.focus();
    }
  } },
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Nome'), name), h('label', { class: 'field' }, h('span', null, 'Imagem'), image)),
    h('label', { class: 'field' }, h('span', null, 'Portas (host:container; só 127.0.0.1, a menos que comece com 0.0.0.0:)'), ports),
    h('label', { class: 'field' }, h('span', null, 'Variáveis de ambiente'), env),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Reinício'), restart), h('label', { class: 'field' }, h('span', null, 'Rede'), net)),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Volumes e limites: use "Nova stack" com um docker-compose.yml. Os nomes das variáveis ficam no histórico; os valores não.'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), btn));
  const close = modal('Novo container — ' + s.name, form, { cls: 'wide', onClose: () => restoreFocus('newctr:' + s.id) });
}

// Stack/projeto a partir de docker-compose.yml colado: revisar (serviços, portas, avisos) e criar com senha.
function newStackModal(s, d) {
  const swarm = (d.swarm || {}).role === 'manager';
  const name = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'ex.: loja', 'aria-label': 'Nome' });
  const mode = h('select', { 'aria-label': 'Modo' }, h('option', { value: 'compose' }, 'docker compose'), swarm ? h('option', { value: 'swarm' }, 'Swarm (stack deploy)') : null);
  const yaml = h('textarea', { rows: 14, placeholder: 'services:\n  web:\n    image: nginx:1.27\n    ports: ["127.0.0.1:8080:80"]', 'aria-label': 'docker-compose.yml', spellcheck: 'false' });
  const err = h('div', { role: 'alert' }), review = h('div', { 'aria-live': 'polite' });
  const check = h('button', { class: 'btn primary' }, 'Revisar');
  const body = () => ({ name: name.value.trim(), mode: mode.value, yaml: yaml.value });
  let gen = 0, creating = false;
  const lock = on => { creating = on; [name, mode, yaml, check].forEach(el => { el.disabled = on; }); };
  const edit = h('form', { onsubmit: async e => {
    e.preventDefault(); fill(err); fill(review);
    check.disabled = true; check.textContent = 'Validando…';
    const g = ++gen;
    try {
      const b = body(), p = await api('POST', '/api/servers/' + s.id + '/stacks/preview', b);
      if (g !== gen) return; // editou durante a validação: a revisão seria de outro arquivo
      const create = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        const pw = await askPassword('Criar ' + b.name, 'Grava o arquivo em ' + p.dir + ' e roda ' + (b.mode === 'swarm' ? 'docker stack deploy' : 'docker compose up -d') +
          ' em ' + s.name + '.' + (p.warnings.length ? ' Você confirma os ' + p.warnings.length + ' aviso(s) acima.' : '') + ' Confirme a senha do painel.');
        if (pw == null) { create.focus(); return; }
        if (g !== gen) return;
        create.disabled = true; create.textContent = 'Subindo…'; lock(true);
        try {
          await api('POST', '/api/servers/' + s.id + '/stacks', Object.assign({ password: pw }, b));
          close(); toast((b.mode === 'swarm' ? 'Stack ' : 'Projeto ') + b.name + ' criado.');
          reloadLive(s).then(() => { drawSide(); drawMap(); });
        } catch (ex) {
          lock(false);
          if (!review.isConnected) { toast(ex.message, true); return; }
          cerr.hidden = false; fill(cerr, h('div', { class: 'error' }, ex.message)); create.disabled = false; create.textContent = 'Criar'; create.focus();
        }
      } }, 'Criar');
      const cerr = h('div', { role: 'alert', hidden: true });
      fill(review, h('h4', null, 'Vai subir em ' + p.dir),
        h('ul', { class: 'conn-list' }, p.services.map(v => h('li', null, h('span', null, h('b', null, v.name), h('small', { class: 'muted' }, ' ' + v.image)),
          h('small', { class: 'mono' }, v.ports.length ? ip(v.ports.join(', ')) : 'sem portas')))),
        p.warnings.length ? h('div', { class: 'note' }, h('b', null, 'Confira antes de criar:'), h('ul', null, p.warnings.map(w => h('li', null, ip(w))))) : null,
        cerr, h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, create));
      create.focus();
      check.disabled = false; check.textContent = 'Revisar';
    } catch (ex) {
      if (g !== gen) return;
      check.disabled = false; check.textContent = 'Revisar';
      fill(err, h('div', { class: 'error' }, ex.message)); check.focus();
    }
  } },
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Nome da stack'), name), h('label', { class: 'field' }, h('span', null, 'Modo'), mode)),
    h('label', { class: 'field' }, h('span', null, 'docker-compose.yml'), yaml),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Só imagens prontas (sem build). Nome já usado é recusado: o painel nunca sobrescreve stack existente. Variáveis em ${...} vêm do .env, editável depois em "Arquivo .env do projeto".'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), check));
  [name, mode, yaml].forEach(el => el.addEventListener('input', () => { if (creating) return; gen++; fill(review); check.disabled = false; check.textContent = 'Revisar'; }));
  const close = modal('Nova stack — ' + s.name, h('div', null, edit, review), { cls: 'wide', onClose: () => restoreFocus('newstack:' + s.id) });
}

// Kubernetes (agente 0.5.0+): deployments por namespace, com seus pods. kube-* só leitura.
const KUBE_OK = new Set(['Running', 'Succeeded', 'Completed']);
function kubeWhy(s, d) {
  if (!s.docker_manage) return '';
  if (d.namespace.startsWith('kube-')) return 'Namespace do próprio Kubernetes: só leitura.';
  return protectedWhy(s, d.name, d.image) || protectedWhy(s, d.namespace + '/' + d.name, '');
}
function kubeSec(s, k) {
  if (k.error) return h('div', { class: 'side-sec' }, h('h4', null, 'Kubernetes'), h('p', { class: 'bad' }, k.error));
  const deps = k.deployments || [], pods = k.pods || [];
  const ns = [...new Set(deps.map(d => d.namespace).concat(pods.map(p => p.namespace)))].sort((a, b) => a.startsWith('kube-') - b.startsWith('kube-') || a.localeCompare(b));
  const podsOf = d => pods.filter(p => p.namespace === d.namespace && p.deploy === d.name);
  const known = new Set(deps.map(d => d.namespace + '/' + d.name));
  const others = n => pods.filter(p => p.namespace === n && !known.has(n + '/' + p.deploy));
  // pods de um deployment: lista aberta se algum está com problema ou se são poucos; senão recolhida
  const podList = (key, list) => {
    if (!list.length) return null;
    const auto = list.some(p => !KUBE_OK.has(p.status)) || list.length <= 3, open = map.ctrFold.has('kp|' + key) ? !auto : auto;
    return h('div', { style: 'flex-basis:100%' },
      h('button', { class: 'linkbtn', type: 'button', 'aria-expanded': String(open), 'data-fk': 'kp:' + key, onclick: () => { map.ctrFold.has('kp|' + key) ? map.ctrFold.delete('kp|' + key) : map.ctrFold.add('kp|' + key); drawSide(); restoreFocus('kp:' + key); } },
        (open ? '▾ ' : '▸ ') + list.length + ' pod(s)'),
      open ? h('ul', { class: 'conn-list kpods' }, list.map(podLi)) : null);
  };
  const acts = d => {
    const env = h('button', { class: 'btn small', type: 'button', 'data-fk': 'kenv:' + s.id + ':' + d.namespace + '/' + d.name, onclick: () => kubeEnvModal(s, d) }, 'Variáveis');
    if (!s.docker_manage) return h('div', { class: 'svc-acts' }, env);
    const why = kubeWhy(s, d), key = 'k:' + s.id + ':' + d.namespace + '/' + d.name, doing = busy[key];
    const b = (act, label, cls) => h('button', { class: 'btn small' + (cls ? ' ' + cls : ''), type: 'button', disabled: !!why || !!doing, title: why || null,
      'data-fk': 'k' + act + ':' + s.id + ':' + d.namespace + '/' + d.name, onclick: () => kubeAction(s, d, act) }, doing === act ? SVC_ACT[act] : label);
    return h('div', { class: 'svc-acts' }, b('scale', 'Escalar'), b('restart', 'Reiniciar', 'danger'), b('rollback', 'Desfazer última atualização', 'danger'), env,
      why ? h('small', { class: 'muted', style: 'flex-basis:100%' }, why) : null);
  };
  const podLi = p => h('li', { class: 'kpod' },
    h('i', { class: 'dot', style: 'background:' + (KUBE_OK.has(p.status) ? 'var(--ok)' : 'var(--bad)'), 'aria-hidden': 'true' }),
    h('span', null, h('span', { class: 'mono' }, p.name), h('small', { class: KUBE_OK.has(p.status) ? 'muted' : 'bad' }, ' ' + p.status + (p.restarts ? ' · ' + p.restarts + ' reinício(s)' : ''))),
    h('span', { class: 'svc-acts' },
      h('button', { class: 'btn small', type: 'button', 'aria-label': 'Logs de ' + p.name, 'data-fk': 'klog:' + s.id + ':' + p.namespace + '/' + p.name, onclick: () => terminalModal(s, 'kube-logs', p.namespace + '/' + p.name) }, 'Logs'),
      p.status === 'Running' ? h('button', { class: 'btn small', type: 'button', 'aria-label': 'Terminal em ' + p.name, 'data-fk': 'kexec:' + s.id + ':' + p.namespace + '/' + p.name, onclick: () => terminalModal(s, 'kube-exec', p.namespace + '/' + p.name) }, 'Terminal') : null));
  return h('div', { class: 'side-sec' },
    h('h4', null, 'Kubernetes' + (k.version ? ' ' + k.version : '') + ' (' + deps.length + ' deployments, ' + pods.length + ' pods)'),
    !deps.length && !pods.length ? h('p', { class: 'muted' }, 'Nenhum deployment.') : ns.map(n => {
      const key = s.id + '|k8s|' + n, open = !map.ctrFold.has(key) && !n.startsWith('kube-') || map.ctrFold.has(key + '|open');
      const ds = deps.filter(d => d.namespace === n), up = ds.filter(d => d.ready >= d.replicas).length, os = others(n);
      return h('div', { class: 'ctr-group' },
        h('button', { class: 'ctr-ghead', type: 'button', 'aria-expanded': String(!!open), 'data-fk': 'kns:' + s.id + ':' + n, onclick: () => {
          if (n.startsWith('kube-')) { map.ctrFold.has(key + '|open') ? map.ctrFold.delete(key + '|open') : map.ctrFold.add(key + '|open'); }
          else { map.ctrFold.has(key) ? map.ctrFold.delete(key) : map.ctrFold.add(key); }
          drawSide(); restoreFocus('kns:' + s.id + ':' + n);
        } }, h('span', { class: 'fold', 'aria-hidden': 'true' }, open ? '▾' : '▸'), h('span', null, 'namespace ' + n), h('small', null, ds.length ? up + '/' + ds.length : os.length + ' pod(s)')),
        open ? h('ul', { class: 'conn-list' }, ds.map(d => h('li', { class: 'svc-item' },
          icon2('docker'), h('span', null, h('b', null, d.name), h('small', { class: 'muted' }, ' ', ip(shortImage(d.image)))),
          h('small', { class: 'mono ' + (d.ready >= d.replicas ? '' : 'bad'), 'aria-label': d.ready + ' de ' + d.replicas + ' prontos' + (d.ready < d.replicas ? ', incompleto' : '') }, d.ready + '/' + d.replicas),
          acts(d),
          podList(s.id + ':' + d.namespace + '/' + d.name, podsOf(d)),
          k.truncated && d.replicas > 0 && !podsOf(d).length ? h('small', { class: 'muted', style: 'flex-basis:100%' }, 'pods não listados (limite do relatório)') : null)).concat(
          os.length ? [h('li', { class: 'svc-item' }, h('span', null, h('b', null, 'Outros pods'), h('small', { class: 'muted' }, ' (StatefulSet, DaemonSet, Job…: só logs e terminal)')), podList(s.id + ':' + n + '/-', os))] : [])) : null);
    }),
    k.truncated ? h('p', { class: 'muted', style: 'font-size:12.5px' }, k.truncated + ' pods a mais não mostrados.') : null);
}

async function kubeAction(s, d, act) {
  const fk = focusKey(), nm = d.namespace + '/' + d.name;
  let body = { action: act };
  if (act === 'scale') {
    const r = await askScale({ name: nm, replicas: d.ready + '/' + d.replicas }); if (!r) { restoreFocus(fk); return; }
    Object.assign(body, r);
  } else {
    const pw = await askPassword(act === 'restart' ? 'Reiniciar ' + nm : 'Desfazer última atualização de ' + nm,
      (act === 'restart' ? 'kubectl rollout restart: troca os pods de ' + nm + ' aos poucos.' : 'kubectl rollout undo: volta ' + nm + ' para a versão anterior (imagem, variáveis).') + ' Confirme a senha do painel.');
    if (pw == null) { restoreFocus(fk); return; }
    body.password = pw;
  }
  runBusy('k:' + s.id + ':' + nm, act, s, async () => {
    const r = await api('POST', '/api/servers/' + s.id + '/kube/' + d.namespace + '/' + d.name + '/action', body);
    return r.ok + '. O agente mostra os pods novos no próximo envio (até 1 minuto).';
  }, fk);
}

// Variáveis literais do 1º container do deployment (kubectl set env). Secret/ConfigMap: só o nome.
function kubeEnvModal(s, d) {
  const nm = d.namespace + '/' + d.name, url = '/api/servers/' + s.id + '/kube/' + d.namespace + '/' + d.name + '/env';
  const why = !s.docker_manage ? 'Ligue "Gerenciar containers" neste servidor para editar.' : kubeWhy(s, d);
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Lendo as variáveis pelo SSH…'));
  const close = modal('Variáveis de ' + nm + ' — ' + s.name, box, { cls: 'wide', onClose: () => restoreFocus('kenv:' + s.id + ':' + nm) });
  api('GET', url).then(r => {
    const ed = envEditor(r.entries, url, !!why);
    const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      fill(ed.err);
      const ch = ed.changes();
      if (ch.error) { fill(ed.err, h('div', { class: 'error' }, ch.error)); return; }
      const names = [Object.keys(ch.set).length ? 'Definir: ' + Object.keys(ch.set).join(', ') : '', ch.unset.length ? 'Remover: ' + ch.unset.join(', ') : ''].filter(Boolean).join(' · ');
      const pw = await askPassword('Aplicar variáveis de ' + nm, names + '. O Kubernetes troca os pods de ' + nm + ' aos poucos. Confirme a senha do painel.');
      apply.focus();
      if (pw == null) return;
      apply.disabled = true; apply.textContent = 'Aplicando…';
      try {
        const x = await api('PUT', url, { password: pw, set: ch.set, unset: ch.unset });
        fill(box, h('p', { role: 'status' }, 'Variáveis de ' + nm + ' alteradas.'),
          x.changed.length ? h('p', null, 'Definidas: ', h('b', { class: 'mono' }, x.changed.join(', '))) : null,
          x.removed.length ? h('p', null, 'Removidas: ', h('b', { class: 'mono' }, x.removed.join(', '))) : null,
          h('p', { class: 'muted' }, x.note),
          h('div', { class: 'note' }, 'Se o deployment veio de um arquivo (kubectl apply, Helm, GitOps), o próximo deploy volta os valores do arquivo. Mude também lá.'),
          h('button', { class: 'btn primary', type: 'button', onclick: close }, 'Fechar'));
        box.querySelector('button.primary').focus();
        toast('Variáveis de ' + nm + ' alteradas.');
      } catch (e) { fill(ed.err, h('div', { class: 'error' }, e.message)); apply.disabled = false; apply.textContent = 'Aplicar'; apply.focus(); }
    } }, 'Aplicar');
    fill(box,
      h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Container ', h('span', { class: 'mono' }, r.container), '. Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico.'),
      why ? h('div', { class: 'note' }, 'Só leitura: ' + why) : null,
      r.refs.length ? h('div', { class: 'note' }, 'Vêm de Secret/ConfigMap (edite no próprio Secret/ConfigMap): ', h('span', { class: 'mono' }, r.refs.join(', '))) : null,
      ed.el, why ? null : h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, apply));
    box.querySelector('input, button')?.focus();
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// Atualizações de segurança: prévia (lista atual), escolha, ensaio, confirmação com senha e acompanhamento.
const UPD_RC = { 0: 'Atualizações instaladas.', 10: 'O ensaio falhou: nada foi instalado.', 11: 'Pouco espaço em disco: nada foi instalado.', 99: 'A atualização foi interrompida antes de terminar.' };
function updatesModal(s) {
  const base = '/api/servers/' + s.id + '/updates/';
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Consultando os pacotes pelo SSH (apt-get update pode levar até 2 minutos)…'));
  let stop = false;
  const close = modal('Atualizações de segurança — ' + s.name, box, { cls: 'wide', onClose: () => { stop = true; restoreFocus('upd:' + s.id); } });
  const follow = () => {
    const log = h('pre', { class: 'diff', style: 'max-height:320px;overflow:auto', 'aria-label': 'Log da atualização' }), st = h('div', { role: 'status' });
    const running = () => fill(st, h('p', null, 'Instalando… pode fechar esta janela: a instalação continua no servidor.'));
    running();
    fill(box, st, log, h('button', { class: 'btn', type: 'button', onclick: close }, 'Fechar'));
    let fails = 0;
    const tick = async () => {
      if (stop || !box.isConnected) return;
      try {
        const r = await api('GET', base + 'status');
        if (stop || !box.isConnected) return;
        fails = 0; log.textContent = r.log || '…'; log.scrollTop = log.scrollHeight;
        const ended = r.active !== 'active' && r.active !== 'activating';
        if (ended) {
          const rc = r.rc == null ? 99 : r.rc, ok = rc === 0;
          fill(st, h('p', null, h('b', { class: ok ? 'ok' : 'bad' }, UPD_RC[rc] || 'A instalação terminou com erro (código ' + rc + '). Veja o log.')),
            rc === 99 || (!ok && rc !== 10 && rc !== 11) ? h('div', { class: 'note' }, 'Se o log terminar no meio da instalação, entre pelo terminal e rode: sudo dpkg --configure -a') : null,
            r.services && r.services.length ? h('div', { class: 'note' }, 'Estes serviços ainda usam as bibliotecas antigas até serem reiniciados (o painel não reinicia): ', h('span', { class: 'mono' }, r.services.join(' '))) : null,
            r.reboot ? h('div', { class: 'note' }, 'O servidor pede reinício para usar o kernel ou as bibliotecas novas. O painel não reinicia sozinho: escolha um horário e reinicie pelo terminal.') : null);
          toast(ok ? 'Atualizações de ' + s.name + ' instaladas.' : 'Atualização de ' + s.name + ': ' + (UPD_RC[rc] || 'terminou com erro.'), !ok);
          refresh(); return;
        }
        running();
      } catch (e) {
        if (e.status === 401) return;
        if (++fails >= 5) {
          fill(st, h('div', { class: 'error' }, 'Sem resposta do servidor: ' + e.message + ' (a instalação continua lá).'),
            h('button', { class: 'btn small', type: 'button', onclick: () => { fails = 0; running(); tick(); } }, 'Tentar de novo'));
          return;
        }
      }
      setTimeout(tick, 4000);
    };
    tick();
  };
  api('POST', base + 'preview').then(p => {
    if (stop) return;
    if (p.running) { follow(); return; }
    const last = p.last_rc != null ? h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Última execução pelo painel (' + (p.last_at || '').replace('T', ' ') + '): ' + (UPD_RC[p.last_rc] || 'código ' + p.last_rc) + ' ',
      h('button', { class: 'linkbtn', type: 'button', onclick: follow }, 'ver log')) : null;
    if (!p.packages.length) { fill(box, h('p', null, 'Nenhuma atualização de segurança pendente agora.'), last, p.warning ? h('div', { class: 'note' }, p.warning) : null); return; }
    const boxes = p.packages.map((k, i) => {
      const wid = 'updw' + i;
      const cb = h('input', { type: 'checkbox', checked: !k.sensitive, 'aria-label': 'Instalar ' + k.name, 'aria-describedby': k.sensitive ? wid : null });
      return { k, cb, row: h('tr', null, h('td', null, cb), h('td', { class: 'mono' }, k.name), h('td', { class: 'mono muted' }, k.current || '—'), h('td', { class: 'mono' }, k.new),
        h('td', null, k.sensitive ? h('small', { class: 'warn', id: wid }, k.sensitive) : null)) };
    });
    const count = h('b'), err = h('div', { role: 'alert' });
    const upd = () => { count.textContent = boxes.filter(b => b.cb.checked).length + ' de ' + boxes.length; };
    boxes.forEach(b => b.cb.addEventListener('change', upd)); upd();
    const all = on => () => { boxes.forEach(b => { b.cb.checked = on; }); upd(); };
    const markAll = h('button', { class: 'linkbtn', type: 'button', onclick: all(true) }, 'marcar todos'), unmark = h('button', { class: 'linkbtn', type: 'button', onclick: all(false) }, 'desmarcar todos');
    const lock = on => { boxes.forEach(b => { b.cb.disabled = on; }); markAll.disabled = unmark.disabled = on; };
    const lowVar = p.free_mb != null && p.free_mb < 300, lowBoot = p.boot_free_mb != null && p.boot_free_mb < 150;
    const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      const pk = boxes.filter(b => b.cb.checked).map(b => b.k.name);
      if (!pk.length) { fill(err, h('div', { class: 'error' }, 'Escolha pelo menos um pacote.')); return; }
      // ensaio: o que entra de fato (dependências) e se algo seria removido; a seleção fica travada até o fim
      fill(err); lock(true); apply.disabled = true; apply.textContent = 'Ensaiando…';
      const done = () => { lock(false); apply.disabled = false; apply.textContent = 'Aplicar'; };
      let sim;
      try { sim = await api('POST', base + 'simulate', { packages: pk }); }
      catch (e) { fill(err, h('div', { class: 'error' }, e.message)); done(); apply.focus(); return; }
      if (sim.removed.length) { fill(err, h('div', { class: 'error' }, 'Para instalar isso o apt removeria ' + sim.removed.join(', ') + '. O painel não remove pacotes: desmarque o que puxa essa remoção ou atualize pelo terminal.')); done(); apply.focus(); return; }
      const sens = p.packages.filter(k => pk.includes(k.name) && k.sensitive).map(k => k.name).concat(sim.extra.filter(x => x.sensitive).map(x => x.name));
      apply.textContent = 'Aplicar';
      const pw = await askPassword('Aplicar ' + pk.length + ' atualizações em ' + s.name,
        'Instala estes pacotes de segurança, sem remover nada e mantendo as configurações atuais. O servidor NÃO é reiniciado.' +
        (sim.extra.length ? ' Por dependência também entram: ' + sim.extra.map(x => x.name).join(', ') + '.' : '') +
        (sens.length ? ' Atenção: ' + [...new Set(sens)].join(', ') + ' podem reiniciar serviços.' : '') + ' Confirme a senha do painel.');
      if (pw == null) { done(); apply.focus(); return; }
      apply.textContent = 'Iniciando…';
      try { await api('POST', base + 'apply', { password: pw, packages: pk }); follow(); }
      catch (e) { fill(err, h('div', { class: 'error' }, e.message)); done(); apply.focus(); }
    } }, 'Aplicar');
    fill(box,
      h('p', null, p.packages.length + ' pacotes de segurança (' + p.manager + '). Marcados: ', count, '. ', markAll, ' · ', unmark),
      h('div', { class: 'note' }, 'Os que reiniciam serviços (Docker, banco, SSH, kernel…) vêm desmarcados: aplique num horário calmo. Nada é removido e o servidor não é reiniciado.'),
      lowVar ? h('div', { class: 'error' }, 'Pouco espaço livre em /var (' + p.free_mb + ' MB): a instalação é recusada abaixo de 300 MB. Libere espaço antes.') : null,
      lowBoot ? h('div', { class: 'note' }, 'Pouco espaço em /boot (' + p.boot_free_mb + ' MB): atualização de kernel é recusada abaixo de 150 MB.') : null,
      p.warning ? h('div', { class: 'note' }, p.warning) : null, last,
      h('div', { style: 'max-height:360px;overflow:auto' }, h('table', { class: 'imgs upd' },
        h('thead', null, h('tr', null, h('th', null, h('span', { class: 'sr' }, 'Instalar')), h('th', null, 'Pacote'), h('th', null, 'Atual'), h('th', null, 'Nova'), h('th', null, h('span', { class: 'sr' }, 'Aviso')))),
        h('tbody', null, boxes.map(b => b.row)))),
      err, h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, apply));
    apply.focus();
  }).catch(e => { if (!stop) fill(box, h('div', { class: 'error' }, e.message)); });
}

function swarmSec(s, sw) {
  const svcs = sw.services || [];
  const acts = v => {
    const env = h('button', { class: 'btn small', type: 'button', 'data-fk': 'svcenv:' + s.id + ':' + v.name, onclick: () => svcEnvModal(s, v) }, 'Variáveis');
    if (!s.docker_manage) return h('div', { class: 'svc-acts' }, env);
    const why = protectedWhy(s, v.name, v.image);
    const doing = busy['s:' + s.id + ':' + v.name];
    const b = (act, label, cls) => h('button', { class: 'btn small' + (cls ? ' ' + cls : ''), type: 'button', disabled: !!why || !!doing, title: why || null,
      'data-fk': act === 'scale' ? 'svc:' + s.id + ':' + v.name : 'svc' + act + ':' + s.id + ':' + v.name, onclick: () => svcAction(s, v, act) }, doing === act ? SVC_ACT[act] : label);
    // docker service scale só vale em modo replicated (global recusa)
    return h('div', { class: 'svc-acts' }, String(v.mode).startsWith('replicated') ? b('scale', 'Escalar') : null, b('restart', 'Reiniciar', 'danger'), b('rollback', 'Desfazer última atualização', 'danger'), env,
      why ? h('small', { class: 'muted', style: 'flex-basis:100%' }, why) : null);
  };
  return h('div', { class: 'side-sec' }, h('h4', null, 'Serviços Swarm (' + svcs.length + ')'),
    svcs.length ? h('ul', { class: 'conn-list' }, svcs.map(v => h('li', { class: 'svc-item' },
      icon2('docker'), h('span', null, h('b', null, v.name), h('small', { class: 'muted' }, ' ' + shortImage(v.image)),
        v.ports ? h('small', { class: 'mono muted', style: 'display:block' }, ip(v.ports)) : null),
      h('small', { class: 'mono' }, v.mode + ' ' + v.replicas),
      acts(v)))) : h('p', { class: 'muted' }, 'Nenhum serviço.'));
}

// Painel lateral de UM container (substitui o do servidor; "←" volta).
function containerSide(s, c) {
  const back = () => { map.ctr = null; drawSide(); drawMap(); };
  const row = (k, v) => v ? h('tr', null, h('th', null, k), h('td', null, v)) : null;
  const ports = c.ports ? c.ports.split(', ').map(p => h('div', { class: 'mono' }, ip(p))) : null;
  const memPct = c.mem_limit_mb ? 100 * c.mem_mb / c.mem_limit_mb : 0;
  return [
    h('div', { class: 'side-head' },
      h('div', { class: 'side-icon', style: 'color:' + ctrColor(c) }, svgIcon('docker')),
      h('div', { class: 'side-title' }, h('button', { class: 'btn small back', 'data-fk': 'back:' + s.id, onclick: () => { const from = 'c:' + s.id + ':' + c.name; back(); restoreFocus(from); } }, '← ' + s.name), h('h2', null, c.name),
        h('div', { class: 'muted' }, ctrGroup(c) + (c.service ? ' · ' + c.service : ''))),
      h('button', { class: 'x', 'aria-label': 'Fechar painel', onclick: () => { map.selected = null; map.ctr = null; drawSide(); drawMap(); } }, '×')),
    h('div', { class: 'side-sec' },
      h('span', { class: 'status', style: 'color:' + ctrColor(c) }, h('i', { class: 'dot', style: 'background:' + ctrColor(c) }),
        (CTR_STATE[c.state] || c.state) + (c.health ? ' · ' + (CTR_HEALTH[c.health] || c.health) : '')),
      h('div', { class: 'muted', style: 'font-size:12.5px;margin-top:4px' }, c.status)),
    c.mem_limit_mb ? h('div', { class: 'side-sec meters', style: 'grid-template-columns:1fr 1fr' },
      meter('CPU', c.cpu_pct || 0, (c.cpu_pct || 0).toFixed(1).replace('.', ',') + '%'),
      meter('Memória', memPct, fmtMB(c.mem_mb || 0) + (c.mem_limit_mb ? ' / ' + fmtMB(c.mem_limit_mb) : ''))) : null,
    h('div', { class: 'side-sec' }, h('table', null, h('tbody', null,
      row('Imagem', h('span', { class: 'mono' }, ip(c.image))),
      row('ID', c.id ? h('span', { class: 'mono' }, c.id) : null),
      row('Criado', c.created),
      row('Reinício', c.restart),
      row('Portas', ports),
      row('Redes', c.networks && c.networks.length ? c.networks.join(', ') : null),
      row('Montagens', c.mounts && c.mounts.length ? c.mounts.map(m => h('div', { class: 'mono' }, m)) : null)))),
    ctrActions(s, c),
    h('div', { class: 'side-actions' },
      h('button', { class: 'btn', onclick: () => terminalModal(s, 'docker-logs', c.name) }, 'Logs'),
      c.state === 'running' ? h('button', { class: 'btn', onclick: () => terminalModal(s, 'docker-exec', c.name) }, 'Terminal') : null,
      h('button', { class: 'btn', onclick: () => envModal(s, c) }, 'Variáveis'),
      c.project && !c.stack ? h('button', { class: 'btn', 'data-fk': 'cenv:' + s.id + ':' + c.name, onclick: () => composeEnvModal(s, c) }, 'Arquivo .env do projeto') : null),
  ];
}

// Variáveis de ambiente: lidas pelo SSH na hora, com valores mascarados. Mostrar um valor pede a
// senha do painel (se a confirmação de 5 min expirou). Os valores só existem dentro do modal.
function envModal(s, c) {
  const url = '/api/servers/' + s.id + '/containers/' + encodeURIComponent(c.name) + '/env';
  const box = h('div', null, h('p', { class: 'muted' }, 'Lendo as variáveis pelo SSH…'));
  modal('Variáveis de ' + c.name + ' — ' + s.name, box, { cls: 'wide' });
  api('POST', url, {}).then(list => fill(box,
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico.'),
    !c.project && !c.stack ? h('div', { class: 'note' }, 'Container criado com docker run: as variáveis só mudam recriando o container (ainda não disponível no painel).') : null,
    list.length ? h('table', { class: 'env' }, h('tbody', null, list.map(v => {
      const cell = h('td', { class: 'mono' }, v.value_mask);
      const btn = h('button', { class: 'btn small', type: 'button', 'aria-label': 'Mostrar ' + v.name, onclick: async () => {
        btn.disabled = true;
        try { const r = await revealVar(url, v.name); if (r) { fill(cell, h('pre', { class: 'secret' }, r.value), copyBtn(r.value)); btn.remove(); } }
        catch (e) { toast(e.message, true); }
        btn.disabled = false;
      } }, 'mostrar');
      return h('tr', null, h('th', { class: 'mono' }, v.name), cell, h('td', null, btn));
    }))) : h('p', { class: 'muted' }, 'Este container não tem variáveis de ambiente.')))
    .catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// Mostrar um valor: usa a confirmação de 5 min; se expirou, pede a senha do painel.
async function revealVar(url, name) {
  try { return await api('POST', url, { reveal: name }); }
  catch (e) {
    if (!e.data || !e.data.need_password) throw e;
    const pw = await askPassword('Confirme a senha do painel', 'Necessário para ver valores de variáveis. Vale por 5 minutos; cada valor exibido fica no histórico.');
    return pw ? api('POST', url, { password: pw, reveal: name }) : null;
  }
}

// ---------- editar variáveis (etapa 3) ----------
// Os valores (revelados ou digitados) só existem nos campos do modal: fechar descarta tudo.
const RE_ENV = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const ENV_MAX = 64 << 10, ENV_CHANGES = 50;

// Tabela NOME | valor | ações. list: [{name, value_mask}]. Devolve {el, changes()}; changes() → {set, unset} ou {error}.
function envEditor(list, revealUrl, readOnly) {
  const rows = [];
  const tbody = h('tbody');
  const row = (name, mask, fresh) => {
    const r = { name, fresh, del: false, inp: null, orig: null };
    const bad = !RE_ENV.test(name); // nome que o painel não grava (ex.: spring.profiles.active): só "mostrar"
    let shown = null; // valor revelado (só dentro do modal)
    // o painel recusa quebra de linha, e o <input> as apagaria em silêncio: valor de várias linhas não se edita aqui
    const multi = () => shown != null && /[\0\r\n]/.test(shown);
    const val = h('td', { class: 'mono' }), acts = h('td', { class: 'env-acts' });
    const tr = h('tr', null, h('th', { class: 'mono' }, name), val, acts);
    const btn = (label, aria, fn) => h('button', { class: 'btn small', type: 'button', 'aria-label': aria + ' ' + name, onclick: fn }, label);
    const newInp = cur => {
      const i = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Novo valor de ' + name, value: cur == null ? '' : cur, placeholder: cur == null ? 'novo valor' : null });
      // colar texto de várias linhas num <input> junta as linhas sem aviso
      i.addEventListener('paste', e => { if (/[\r\n]/.test(e.clipboardData.getData('text'))) { e.preventDefault(); toast('O valor colado tem várias linhas; o painel não aceita quebra de linha.', true); } });
      return i;
    };
    const draw = focus => {
      tr.classList.toggle('del', r.del);
      fill(val, r.inp && !r.del ? r.inp : shown != null ? [h('pre', { class: 'secret' }, shown), copyBtn(shown),
        multi() && !readOnly && !bad ? h('small', { class: 'muted env-multi' }, 'Este valor tem várias linhas e não pode ser editado pelo painel.') : null] : r.del && fresh ? '' : mask);
      fill(acts,
        !fresh && shown == null && !r.inp && !r.del ? btn('mostrar', 'Mostrar', async e => {
          e.target.disabled = true;
          try { const x = await revealVar(revealUrl, name); if (x) { shown = x.value; draw('button'); return; } }
          catch (ex) { toast(ex.message, true); }
          e.target.disabled = false; e.target.focus();
        }) : null,
        readOnly || bad ? null : r.del ? btn('desfazer', 'Desfazer remoção de', () => { r.del = false; r.inp = r.keep || null; r.keep = null; draw(r.inp ? 'input' : 'button'); })
          : [r.inp && !fresh ? btn('cancelar', 'Cancelar edição de', () => { r.inp = null; draw('button'); })
            : !r.inp && !multi() ? btn('editar', 'Editar', () => { r.inp = newInp(shown); r.orig = shown; draw('input'); }) : null,
          btn('remover', 'Remover', () => {
            if (fresh) { rows.splice(rows.indexOf(r), 1); tr.remove(); tbody.closest('.env-ed')?.querySelector('.env-add input')?.focus(); return; }
            r.del = true; r.keep = r.inp; r.inp = null; draw('button'); // keep: o desfazer devolve o que foi digitado
          })]);
      // sem botão de ação (só leitura, nome fora do padrão): o foco vai para o Copiar
      if (focus) (focus === 'input' ? r.inp : acts.querySelector('button') || val.querySelector('button'))?.focus();
    };
    if (fresh) r.inp = newInp(null);
    draw();
    if (bad && !readOnly) tr.title = 'Nome fora do padrão (letras, números e _): o painel não edita esta variável.';
    rows.push(r); tbody.append(tr);
  };
  list.forEach(v => row(v.name, v.value_mask, false));

  const err = h('div', { role: 'alert' });
  let add = null;
  if (!readOnly) {
    const name = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'NOME_DA_VARIAVEL', 'aria-label': 'Nome da nova variável' });
    const doAdd = () => {
      fill(err);
      const n = name.value.trim();
      const msg = !RE_ENV.test(n) ? 'Nome inválido: letras, números e _, sem começar por número (até 128).'
        : rows.some(r => r.name === n) ? n + ' já está na lista; use "editar".' : '';
      if (msg) { fill(err, h('div', { class: 'error' }, msg)); name.focus(); return; }
      row(n, '', true); name.value = '';
      rows[rows.length - 1].inp.focus();
    };
    name.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); doAdd(); } });
    add = h('div', { class: 'env-add' }, name, h('button', { class: 'btn small', type: 'button', onclick: doAdd }, 'Adicionar variável'));
  }
  const changes = () => {
    const set = {}, unset = [];
    for (const r of rows) {
      if (r.del) { unset.push(r.name); continue; }
      if (!r.inp) continue;
      const v = r.inp.value;
      if (!r.fresh && v === (r.orig == null ? '' : r.orig)) {
        if (r.orig == null) return { error: 'Digite o novo valor de ' + r.name + ' ou use "cancelar". Para deixar vazia, mostre o valor antes e apague.' };
        continue; // revelado e não mudou
      }
      if (/[\0\r\n]/.test(v)) return { error: 'O valor de ' + r.name + ' tem quebra de linha ou caractere nulo; não é aceito.' };
      if (new TextEncoder().encode(v).length > ENV_MAX) return { error: 'O valor de ' + r.name + ' passa de 64 KiB.' };
      set[r.name] = v;
    }
    const n = Object.keys(set).length + unset.length;
    if (!n) return { error: 'Nenhuma alteração.' };
    if (n > ENV_CHANGES) return { error: 'No máximo ' + ENV_CHANGES + ' alterações por vez.' };
    return { set, unset };
  };
  const el = h('div', { class: 'env-ed' },
    rows.length || !readOnly ? h('table', { class: 'env' }, tbody) : h('p', { class: 'muted' }, 'Nenhuma variável.'), add, err);
  return { el, changes, err };
}

// Variáveis de um serviço Swarm: docker service update --env-add/--env-rm (valores vão pela entrada padrão).
function svcEnvModal(s, v) {
  const url = '/api/servers/' + s.id + '/services/' + encodeURIComponent(v.name) + '/env';
  const why = !s.docker_manage ? 'Ligue "Gerenciar containers" neste servidor para editar.' : protectedWhy(s, v.name, v.image);
  // serviço de stack (nome "<stack>_..."): o próximo docker stack deploy volta os valores do arquivo
  const dk = (s.report && s.report.docker) || {};
  const stacks = ((dk.swarm && dk.swarm.stacks) || []).concat((dk.containers || []).map(x => x.stack).filter(Boolean));
  const stackNote = stacks.some(st => v.name.startsWith(st + '_'))
    ? h('div', { class: 'note' }, 'Este serviço é de uma stack: o próximo docker stack deploy volta as variáveis do arquivo da stack. Mude também no arquivo.') : null;
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Lendo as variáveis pelo SSH…'));
  const close = modal('Variáveis do serviço ' + v.name + ' — ' + s.name, box, { cls: 'wide', onClose: () => restoreFocus('svcenv:' + s.id + ':' + v.name) });
  api('GET', url).then(list => {
    const ed = envEditor(list, url, !!why);
    const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      fill(ed.err);
      const ch = ed.changes();
      if (ch.error) { fill(ed.err, h('div', { class: 'error' }, ch.error)); return; }
      const n = Object.keys(ch.set).length + ch.unset.length;
      const names = [Object.keys(ch.set).length ? 'Definir: ' + Object.keys(ch.set).join(', ') : '', ch.unset.length ? 'Remover: ' + ch.unset.join(', ') : ''].filter(Boolean).join(' · ');
      const pw = await askPassword('Aplicar variáveis de ' + v.name, names + '. O Swarm recria os containers do serviço ' + v.name + ', um a um. Confirme a senha do painel.');
      apply.focus();
      if (pw == null) return;
      apply.disabled = true; apply.textContent = 'Aplicando…';
      try {
        const r = await api('PUT', url, { password: pw, set: ch.set, unset: ch.unset });
        fill(box, h('p', { role: 'status' }, 'Variáveis do serviço ' + v.name + ' alteradas.'),
          r.changed.length ? h('p', null, 'Definidas: ', h('b', { class: 'mono' }, r.changed.join(', '))) : null,
          r.removed.length ? h('p', null, 'Removidas: ', h('b', { class: 'mono' }, r.removed.join(', '))) : null,
          h('p', { class: 'muted' }, r.note),
          h('div', { class: 'note' }, 'O Swarm troca os containers aos poucos. Se der errado, use Desfazer última atualização.'), stackNote,
          h('button', { class: 'btn primary', type: 'button', onclick: close }, 'Fechar'));
        box.querySelector('button.primary').focus();
        toast('Variáveis do serviço ' + v.name + ' alteradas.');
      } catch (e) { fill(ed.err, h('div', { class: 'error' }, e.message)); apply.disabled = false; apply.textContent = 'Aplicar'; apply.focus(); }
    } }, 'Aplicar');
    fill(box,
      h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico. Para mudar um valor sem vê-lo, use "editar" e digite o novo.'),
      why ? h('div', { class: 'note' }, 'Só leitura: ' + why) : stackNote,
      ed.el, why ? null : h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, apply));
    box.querySelector('input, button')?.focus();
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// Arquivo .env de um projeto compose: revisar a diferença antes, gravar com senha, docker compose up -d opcional.
function composeEnvModal(s, c) {
  const url = '/api/servers/' + s.id + '/compose/' + encodeURIComponent(c.project) + '/env';
  const qurl = url + '?container=' + encodeURIComponent(c.name);
  // o painel confere o projeto e cada container dele; aqui a mesma regra, para avisar antes
  const mates = ((s.report && s.report.docker.containers) || []).filter(x => x.project === c.project);
  const why = !s.docker_manage ? 'Ligue "Gerenciar containers" neste servidor para editar.'
    : protectedWhy(s, c.project, '') || mates.map(x => protectedWhy(s, x.name, x.image)).find(Boolean) || '';
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Lendo o .env pelo SSH…'));
  const close = modal('Arquivo .env do projeto ' + c.project + ' — ' + s.name, box, { cls: 'wide', onClose: () => restoreFocus('cenv:' + s.id + ':' + c.name) });
  api('GET', qurl).then(d => {
    const ed = envEditor(d.entries, qurl, !!why);
    const up = h('input', { type: 'checkbox', checked: true });
    const review = h('div', { 'aria-live': 'polite' });
    const edit = h('div', null, ed.el,
      why ? null : [h('label', { class: 'check' }, up, h('span', null, 'Recriar os containers agora (docker compose up -d)',
        h('small', { class: 'muted', style: 'display:block' }, 'Roda docker compose up -d só nos serviços do projeto ' + c.project + ' que estão rodando (os parados continuam parados); os que usam as variáveis alteradas reiniciam. Sem isso, o .env muda mas eles continuam com os valores antigos até serem recriados.'))),
      h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, h('button', { class: 'btn primary', type: 'button', onclick: async e => {
        fill(ed.err);
        const ch = ed.changes();
        if (ch.error) { fill(ed.err, h('div', { class: 'error' }, ch.error)); return; }
        const body = { container: c.name, set: ch.set, unset: ch.unset, apply: up.checked };
        e.target.disabled = true;
        try {
          const p = await api('POST', url + '/preview', body);
          edit.hidden = true;
          showReview(Object.assign({ expect_sha: p.sha }, body), p.diff);
        } catch (ex) { fill(ed.err, h('div', { class: 'error' }, ex.message)); }
        e.target.disabled = false;
      } }, 'Revisar alterações'))]);
    const showReview = (body, diff) => {
      const err = h('div', { role: 'alert' });
      const back = h('button', { class: 'btn', type: 'button', onclick: () => { fill(review); edit.hidden = false; edit.querySelector('button.primary').focus(); } }, 'Voltar');
      const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        fill(err);
        const pw = await askPassword('Gravar o .env de ' + c.project, 'Grava ' + (d.env_file || d.working_dir + '/.env') + ' (cópia do anterior fica ao lado)' +
          (body.apply ? ' e roda docker compose up -d nos serviços que estão rodando: os afetados reiniciam.' : '.') + ' Confirme a senha do painel.');
        apply.focus();
        if (pw == null) return;
        apply.disabled = back.disabled = true; apply.textContent = 'Gravando…';
        try {
          const r = await api('PUT', url, Object.assign({ password: pw }, body));
          fill(box, h('p', { role: 'status' }, '.env de ' + c.project + ' gravado.'), h('pre', { class: 'diff' }, r.diff.join('\n')),
            h('div', { class: 'note' }, r.applied ? 'docker compose up -d: ' + r.note + '.' : 'Os containers só passam a usar os valores novos quando forem recriados.'),
            r.aviso ? h('div', { class: 'error', role: 'alert' }, r.aviso) : null,
            h('button', { class: 'btn primary', type: 'button', onclick: close }, 'Fechar'));
          box.querySelector('button.primary').focus();
          toast('.env do projeto ' + c.project + ' gravado.');
          if (r.applied) reloadLive(s).then(() => { drawSide(); drawMap(); });
        } catch (ex) {
          // 409: o .env mudou desde a revisão (ou há outra alteração em andamento): volta para revisar de novo
          if (ex.status === 409) { fill(review); edit.hidden = false; fill(ed.err, h('div', { class: 'error' }, ex.message)); edit.querySelector('button.primary').focus(); return; }
          fill(err, h('div', { class: 'error' }, ex.message)); apply.disabled = back.disabled = false; apply.textContent = 'Gravar'; apply.focus();
        }
      } }, 'Gravar');
      fill(review, h('h4', null, 'O que vai mudar'), h('pre', { class: 'diff' }, diff.join('\n')),
        h('p', { class: 'muted', style: 'font-size:12.5px' }, '+ nova · ~ alterada · - removida' + (body.apply ? ' · depois roda docker compose up -d' : ' · sem recriar os containers')),
        err, h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, back, apply));
      apply.focus();
    };
    const others = d.others || [];
    fill(box,
      h('p', null, 'Pasta do projeto: ', h('span', { class: 'mono' }, d.working_dir)),
      h('p', null, 'Arquivo: ', h('span', { class: 'mono' }, d.env_file || d.working_dir + '/.env')),
      !d.exists ? h('div', { class: 'note' }, why ? 'O projeto não tem arquivo .env.' : 'O projeto ainda não tem arquivo .env. Adicione variáveis abaixo para criá-lo.') : null,
      d.comments ? h('p', { class: 'muted', style: 'font-size:12.5px' }, d.comments + ' linha(s) de comentário ou em branco serão preservadas.') : null,
      h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico. Para mudar um valor sem vê-lo, use "editar" e digite o novo.'),
      why ? h('div', { class: 'note' }, 'Só leitura: ' + why) : null,
      edit, review,
      others.length ? [h('h4', null, 'Definidas no compose.yml (não editáveis aqui)'),
        h('ul', { class: 'prot-auto' }, others.map(o => h('li', { class: 'mono', title: o.origem }, o.name)))] : null);
    box.querySelector('input, button')?.focus();
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// ---------- ações em containers (etapa 2) ----------
// O painel confere tudo de novo; aqui só se decide o que mostrar.

// Mesma regra do protectedReason do painel (mesmas mensagens).
const AUTO_PROT = /^(sentinela|traefik)([_.-]|$)/;
const SWARM_TASK = /^[^.]+\.([0-9]+|[a-z0-9]{25})\.[a-z0-9]{25}$/; // réplica N ou serviço global (id do nó)
function protectedWhy(s, name, image) {
  if (AUTO_PROT.test(name)) return name + ' é protegido automaticamente (painel ou Traefik).';
  image = image || '';
  const base = image.slice(image.lastIndexOf('/') + 1);
  if (['traefik', 'sentinela'].some(p => image.startsWith(p) || base.startsWith(p))) return name + ' usa a imagem ' + image + ', protegida automaticamente.';
  const p = (s.docker_protected || []).find(p => p.endsWith('*') ? name.startsWith(p.slice(0, -1)) : name === p);
  return p ? name + ' está na lista de protegidos deste servidor (' + p + ').' : '';
}

// Ações em andamento (sobrevivem ao redesenho do refresh de 15 s): chave → ação.
const busy = {};
const curServer = s => servers.find(x => x.id === s.id) || s;

// Mescla a releitura por SSH (l = map.live[id]: list, services, images) no relatório em memória
// (portas e stats ficam do agente).
function applyLive(s, l) {
  const d = s.report.docker;
  if (l.list) {
    const old = new Map(d.containers.map(c => [c.name, c]));
    d.containers = l.list.map(n => {
      const o = old.get(n.name);
      if (!o) return n;
      const was = o.state;
      Object.assign(o, n, { ports: o.ports });
      // a leitura ao vivo não traz healthcheck: o do agente só vale se o estado não mudou
      if (o.state !== was || o.state !== 'running') delete o.health;
      if (o.state !== 'running') { delete o.cpu_pct; delete o.mem_mb; delete o.mem_limit_mb; }
      return o;
    });
    d.truncated = 0; // lista ao vivo é completa
  }
  if (l.services) d.swarm = Object.assign(d.swarm || {}, { services: l.services });
  if (l.images) d.images = l.images;
}

async function reloadLive(s0) {
  try {
    const r = await api('GET', '/api/servers/' + s0.id + '/containers/live');
    const s = curServer(s0);
    if (!s.report) return;
    // ponytail: vale até chegar relatório do agente coletado depois (relógio do navegador x do servidor; diferença de segundos só atrasa a troca).
    map.live[s.id] = Object.assign(map.live[s.id] || {}, { at: Date.now(), list: r.containers, services: r.services });
    applyLive(s, map.live[s.id]);
  } catch (e) { toast('Ação feita, mas não consegui reler os containers: ' + e.message, true); }
}

// Roda uma ação com o botão travado em "…ndo…"; depois relê os containers e redesenha.
// fk: foco de antes do modal (quando o modal fecha, o foco já está no body).
async function runBusy(key, act, s, fn, fk) {
  fk = fk || focusKey();
  busy[key] = act; drawSide();
  try { toast(await fn()); if (curServer(s).report?.docker?.installed) await reloadLive(s); }
  catch (e) { toast(e.message, true); }
  delete busy[key];
  // não rouba o foco de quem já foi para outro lugar; com a busca focada, não redesenha o painel
  const ae = document.activeElement, free = !ae || ae === document.body, keep = focusKey();
  if (!ae?.classList.contains('ctr-search')) drawSide();
  drawMap();
  if (!free) { restoreFocus(keep); return; }
  restoreFocus(fk);
  if (fk && fk.startsWith('ca:') && !document.querySelector('[data-fk="' + fk + '"]')) document.querySelector('[data-fk^="ca:"]')?.focus({ preventScroll: true }); // Parar virou Iniciar
}

async function toggleManage(s) {
  const on = !s.docker_manage;
  const pw = await askPassword(on ? 'Ligar gerenciar containers' : 'Desligar gerenciar containers',
    on ? 'Permite iniciar, parar, reiniciar e remover containers, escalar serviços e limpar imagens de ' + s.name + ' pelo painel. Cada ação fica no histórico. Confirme a senha do painel.'
      : 'O painel volta a só mostrar os containers de ' + s.name + '. Confirme a senha do painel.');
  if (pw == null) { restoreFocus('sw:' + s.id); return; }
  try {
    const r = await api('PUT', '/api/servers/' + s.id + '/docker-manage', { password: pw, enabled: on });
    curServer(s).docker_manage = r.docker_manage;
    toast('Gerenciar containers ' + (r.docker_manage ? 'ligado' : 'desligado') + ' em ' + s.name + '.');
    drawSide(); restoreFocus('sw:' + s.id);
  } catch (e) { toast(e.message, true); }
}

function protectedModal(s) {
  const auto = ((s.report && s.report.docker.containers) || []).filter(c => protectedWhy({}, c.name, c.image)).map(c => c.name);
  const ta = h('textarea', { 'aria-label': 'Containers protegidos, um por linha', rows: 6, placeholder: 'banco-producao\nclientex_*' }, (s.docker_protected || []).join('\n'));
  const pw = h('input', { type: 'password', autocomplete: 'current-password' });
  const err = h('div', { role: 'alert' });
  const btn = h('button', { class: 'btn primary' }, 'Salvar');
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); btn.disabled = true; fill(err);
    try {
      const r = await api('PUT', '/api/servers/' + s.id + '/docker-protected', { password: pw.value, list: ta.value.split('\n') });
      curServer(s).docker_protected = r.docker_protected;
      drawSide(); close(); toast('Lista de protegidos salva.');
    } catch (ex) { fill(err, h('div', { class: 'error' }, ex.message)); btn.disabled = false; }
  } },
    h('p', { class: 'muted' }, 'Protegidos não podem ser parados, pausados, reiniciados nem removidos pelo painel. Um nome de container por linha; termine com * para valer como prefixo.'),
    h('label', { class: 'field' }, h('span', null, 'Marcados por você'), ta),
    h('div', { class: 'field' }, h('span', { class: 'muted', style: 'font-size:12.5px' }, 'Automáticos (não editáveis): nomes que começam com sentinela ou traefik e containers das imagens sentinela/traefik.'),
      auto.length ? h('ul', { class: 'prot-auto' }, auto.map(n => h('li', { class: 'mono' }, n))) : null),
    h('label', { class: 'field' }, h('span', null, 'Senha do painel'), pw),
    err, btn);
  const close = modal('Containers protegidos — ' + s.name, form, { onClose: () => restoreFocus('prot:' + s.id) });
}

// Remover: digitar o nome exato + senha, num só modal. Devolve {confirm, password} ou null.
function askRemove(c) {
  return new Promise(resolve => {
    let done = false;
    const name = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Nome do container' });
    const pw = h('input', { type: 'password', autocomplete: 'current-password' });
    const btn = h('button', { class: 'btn danger', disabled: true }, 'Remover');
    name.addEventListener('input', () => { btn.disabled = name.value !== c.name; });
    const form = h('form', { onsubmit: e => { e.preventDefault(); if (name.value !== c.name) return; done = true; resolve({ confirm: name.value, password: pw.value }); close(); } },
      h('p', null, 'O container ', h('b', { class: 'mono' }, c.name), ' será removido à força (docker rm -f). Volumes nomeados ficam; o que estiver só dentro do container se perde.'),
      h('label', { class: 'field' }, h('span', null, 'Digite o nome exato do container'), name),
      h('label', { class: 'field' }, h('span', null, 'Senha do painel'), pw), btn);
    const close = modal('Remover container', form, { onClose: () => { if (!done) { done = true; resolve(null); } } });
  });
}

// [rótulo, rótulo durante, pede senha]
const CTR_ACT = {
  start: ['Iniciar', 'Iniciando…'], stop: ['Parar', 'Parando…', true], restart: ['Reiniciar', 'Reiniciando…', true],
  pause: ['Pausar', 'Pausando…', true], unpause: ['Retomar', 'Retomando…'], remove: ['Remover', 'Removendo…', true],
};
const CTR_DONE = { start: 'iniciado', stop: 'parado', restart: 'reiniciado', pause: 'pausado', unpause: 'retomado', remove: 'removido' };

function ctrAction(s, c, act) {
  const needPw = CTR_ACT[act][2], fk = focusKey();
  (async () => {
    let body = { action: act };
    if (act === 'remove') {
      const r = await askRemove(c); if (!r) { restoreFocus(fk); return; }
      Object.assign(body, r);
    } else if (needPw) {
      const pw = await askPassword(CTR_ACT[act][0] + ' ' + c.name, 'O container ' + c.name + ' ficará fora do ar' + (act === 'restart' ? ' por alguns segundos' : '') + '. Confirme a senha do painel.');
      if (pw == null) { restoreFocus(fk); return; }
      body.password = pw;
    }
    runBusy('c:' + s.id + ':' + c.name, act, s, async () => {
      await api('POST', '/api/servers/' + s.id + '/containers/' + encodeURIComponent(c.name) + '/action', body);
      return 'Container ' + c.name + ' ' + CTR_DONE[act] + '.';
    }, fk);
  })();
}

// Barra de ações do painel do container (só com "Gerenciar containers" ligado).
function ctrActions(s, c) {
  if (!s.docker_manage) return null;
  if (SWARM_TASK.test(c.name) && c.service) {
    // o botão só leva a algum lugar se este servidor é manager e lista o serviço
    const sw = s.report && s.report.docker.swarm, here = sw && sw.role === 'manager' && (sw.services || []).some(v => v.name === c.service);
    return h('div', { class: 'side-sec note', style: 'margin:0' }, 'Gerenciado pelo serviço ', h('b', null, c.service), '. Parar ou remover aqui não adianta: o Swarm recria o container. ',
      here ? h('button', { class: 'btn small', type: 'button', onclick: () => { map.ctr = null; drawSide(); drawMap(); restoreFocus('svc:' + s.id + ':' + c.service); } }, 'Ações do serviço')
        : 'Use as ações do serviço no painel do manager do Swarm.');
  }
  const acts = c.state === 'running' || c.state === 'restarting' ? ['stop', 'restart', 'pause'] : c.state === 'paused' ? ['unpause'] : ['start', 'remove'];
  const why = protectedWhy(s, c.name, c.image), doing = busy['c:' + s.id + ':' + c.name];
  return h('div', { class: 'side-sec' },
    h('div', { class: 'svc-acts', role: 'group', 'aria-label': 'Ações no container' }, acts.map(a => {
      // mesma regra do servidor (dockerops_container.go): protegido só aceita iniciar e retomar
      const locked = a !== 'start' && a !== 'unpause' && !!why;
      return h('button', { class: 'btn' + (CTR_ACT[a][2] ? ' danger' : ''), type: 'button', disabled: locked || !!doing, title: locked ? why : null,
        'aria-disabled': locked ? 'true' : null,
        'data-fk': 'ca:' + a, onclick: () => ctrAction(s, c, a) }, CTR_ACT[a][doing === a ? 1 : 0]);
    })),
    doing ? h('p', { class: 'muted', role: 'status', style: 'font-size:12.5px;margin:6px 0 0' }, CTR_ACT[doing][1]) : null,
    why ? h('p', { class: 'muted', style: 'font-size:12.5px;margin:6px 0 0' }, why) : null);
}

// Escalar: número de 0 a 50; reduzir (ou 0, que para o serviço) pede a senha. Devolve {replicas, password?} ou null.
function askScale(v) {
  return new Promise(resolve => {
    let done = false;
    const cur = parseInt(String(v.replicas).split('/').pop(), 10); // "2/3" → 3; sem barra, o próprio número
    const num = h('input', { type: 'number', min: 0, max: 50, step: 1, required: true, value: isNaN(cur) ? 1 : cur });
    const pw = h('input', { type: 'password', autocomplete: 'current-password' });
    const warn = h('div', { role: 'status' });
    const zero = () => num.value !== '' && Number(num.value) === 0;
    const less = () => num.value !== '' && (zero() || (!isNaN(cur) && Number(num.value) < cur));
    const upd = () => fill(warn, less() ? h('div', { class: 'error' }, zero() ? '0 réplicas para o serviço: todos os containers dele saem do ar. Pede a senha do painel.'
      : 'Menos réplicas: os containers a mais saem do ar. Pede a senha do painel.',
      h('label', { class: 'field', style: 'margin:8px 0 0' }, h('span', null, 'Senha do painel'), pw)) : null);
    num.addEventListener('input', upd); upd();
    const form = h('form', { onsubmit: e => {
      e.preventDefault();
      const n = Number(num.value);
      if (!Number.isInteger(n) || n < 0 || n > 50) return;
      if (less() && !pw.value) { pw.focus(); return; }
      done = true; resolve(less() ? { replicas: n, password: pw.value } : { replicas: n }); close();
    } },
      h('p', { class: 'muted' }, 'Réplicas agora: ' + v.replicas + '.'),
      h('label', { class: 'field' }, h('span', null, 'Quantas réplicas (0 a 50)'), num), warn,
      h('button', { class: 'btn primary' }, 'Escalar'));
    const close = modal('Escalar ' + v.name, form, { onClose: () => { if (!done) { done = true; resolve(null); } } });
  });
}

const SVC_ACT = { scale: 'Escalando…', restart: 'Reiniciando…', rollback: 'Desfazendo…' };
async function svcAction(s, v, act) {
  const fk = focusKey();
  let body = { action: act };
  if (act === 'scale') {
    const r = await askScale(v); if (!r) { restoreFocus(fk); return; }
    Object.assign(body, r);
  } else {
    const pw = await askPassword(act === 'restart' ? 'Reiniciar ' + v.name : 'Desfazer última atualização de ' + v.name,
      (act === 'restart' ? 'Recria todos os containers do serviço ' + v.name + ', um a um.' : 'Volta o serviço ' + v.name + ' para a configuração anterior (imagem, variáveis, réplicas).') + ' Confirme a senha do painel.');
    if (pw == null) { restoreFocus(fk); return; }
    body.password = pw;
  }
  runBusy('s:' + s.id + ':' + v.name, act, s, async () => {
    const r = await api('POST', '/api/servers/' + s.id + '/services/' + encodeURIComponent(v.name) + '/action', body);
    return r.ok + '.';
  }, fk);
}

function imagesModal(s) {
  // O refresh de 15 s troca os objetos dos servidores: sempre o relatório do servidor atual.
  const D = () => curServer(s).report.docker;
  // Baixadas/apagadas ficam em map.live até o agente trazer o estado novo (applyLive reaplica).
  const setImages = imgs => { D().images = imgs; map.live[s.id] = Object.assign(map.live[s.id] || {}, { imgAt: Date.now(), images: imgs }); draw(); drawSide(); };
  // Resumo e tabela redesenham depois de baixar/limpar (sem esperar o agente).
  const summary = h('p'), table = h('div');
  const draw = () => {
    const d = D(), imgs = (d.images || []).slice().sort((a, b) => a.in_use - b.in_use || b.size_mb - a.size_mb), unused = imgs.filter(i => !i.in_use);
    fill(summary, imgs.length + ' imagens · ', h('b', null, unused.length + ' sem uso'), ' ocupando ', h('b', null, fmtMB(unused.reduce((a, i) => a + i.size_mb, 0))));
    fill(table, d.images_truncated ? h('p', { class: 'muted' }, 'Mostrando ' + imgs.length + ' de ' + (imgs.length + d.images_truncated) + '.') : null,
      h('table', { class: 'imgs' }, h('thead', null, h('tr', null, h('th', null, 'Imagem'), h('th', null, 'ID'), h('th', null, 'Tamanho'), h('th', null, 'Criada'), h('th', null, 'Uso'))),
        h('tbody', null, imgs.map(i => h('tr', null, h('td', { class: 'mono' }, ip(i.repo + ':' + i.tag)), h('td', { class: 'mono' }, i.id),
          h('td', null, fmtMB(i.size_mb)), h('td', { title: i.created || '' }, (i.created || '—').slice(0, 10)), h('td', { class: i.in_use ? 'ok' : 'muted', style: 'white-space:nowrap' }, i.in_use ? 'em uso' : 'sem uso'))))));
  };
  const work = h('div', { 'aria-live': 'polite' });
  const ref = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'ex.: nginx:1.27 ou ghcr.io/empresa/app:2.1', 'aria-label': 'Imagem a baixar' });
  const pullBtn = h('button', { class: 'btn' }, 'Baixar imagem');
  const pull = h('form', { class: 'img-pull', onsubmit: async e => {
    e.preventDefault();
    if (!ref.value.trim()) { ref.focus(); return; }
    pullBtn.disabled = true; pullBtn.textContent = 'Baixando…';
    try {
      const r = await api('POST', '/api/servers/' + s.id + '/images/pull', { ref: ref.value.trim() });
      toast('Imagem baixada: ' + r.pulled); ref.value = '';
      if (r.image) {
        // tag existente atualizada: substitui a linha do mesmo repo:tag
        const cur = D().images || [], same = i => i.repo === r.image.repo && i.tag === r.image.tag;
        r.image.in_use = cur.some(i => i.id === r.image.id && i.in_use);
        setImages(cur.filter(i => !same(i)).concat(r.image));
      }
    }
    catch (ex) { toast(ex.message, true); }
    pullBtn.disabled = false; pullBtn.textContent = 'Baixar imagem';
  } }, ref, pullBtn);
  const pruneBtn = h('button', { class: 'btn danger', type: 'button', onclick: () => prunePreview(s, work, pruneBtn, removed => setImages((D().images || []).filter(i => !removed.includes(i.id)))) }, 'Limpar sem uso');
  draw();
  modal('Imagens — ' + s.name, h('div', null,
    summary,
    s.docker_manage ? h('div', { class: 'img-tools' }, pull, pruneBtn) : h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Ligue "Gerenciar containers" no painel do servidor para baixar e limpar imagens.'),
    work, table), { cls: 'wide' });
}

// Limpeza: prévia (o que nenhum container usa, sem protegidas) → marcar → senha → apagar os ids marcados.
async function prunePreview(s, work, btn, onRemoved) {
  btn.disabled = true;
  fill(work, h('p', { class: 'muted' }, 'Calculando o que pode ser apagado…'));
  let r;
  try { r = await api('POST', '/api/servers/' + s.id + '/images/prune-preview'); }
  catch (e) { fill(work, h('div', { class: 'error' }, e.message)); btn.disabled = false; return; }
  btn.disabled = false;
  if (!r.images.length) { fill(work, h('p', { class: 'note' }, 'Nada para limpar: todas as imagens estão em uso ou protegidas.')); return; }
  const boxes = r.images.map(i => h('input', { type: 'checkbox', checked: true, 'aria-label': 'Apagar ' + (i.tags || i.id) }));
  boxes.forEach((b, k) => { b.checked = true; b._img = r.images[k]; });
  const sum = h('b');
  const go = h('button', { class: 'btn danger', type: 'button' });
  const upd = () => {
    const sel = boxes.filter(b => b.checked);
    sum.textContent = sel.length + ' de ' + boxes.length + ' marcadas · ' + fmtMB(sel.reduce((a, b) => a + b._img.size_mb, 0));
    go.textContent = 'Apagar ' + sel.length + ' imagem(ns)'; go.disabled = !sel.length;
  };
  boxes.forEach(b => b.addEventListener('change', upd));
  go.addEventListener('click', async () => {
    const ids = boxes.filter(b => b.checked).map(b => b._img.id);
    const pw = await askPassword('Limpar imagens', 'Apaga ' + ids.length + ' imagem(ns) sem uso de ' + s.name + '. Não dá para desfazer (só baixando de novo). Confirme a senha do painel.');
    if (pw == null) { go.focus(); return; }
    go.disabled = true;
    // o painel aceita no máximo 40 ids por chamada: lotes em sequência, mesma senha
    const res = { removed: [], failed: [] };
    let stop = null;
    for (let k = 0; k < ids.length; k += 40) {
      go.textContent = 'Apagando ' + Math.min(k + 40, ids.length) + ' de ' + ids.length + '…';
      try {
        const x = await api('POST', '/api/servers/' + s.id + '/images/prune', { password: pw, ids: ids.slice(k, k + 40) });
        res.removed.push(...x.removed); res.failed.push(...x.failed);
      } catch (e) { stop = e; break; }
    }
    if (stop && !res.removed.length && !res.failed.length) { toast(stop.message, true); upd(); return; }
    const tag = id => { const i = r.images.find(x => x.id === id); return i && i.tags ? i.tags : id; };
    fill(work, h('div', { class: 'note' },
      h('p', { style: 'margin:0 0 6px' }, h('b', null, res.removed.length + ' apagada(s)'), res.failed.length ? ', ' + res.failed.length + ' com falha' : ''),
      stop ? h('p', { class: 'bad', style: 'margin:0 0 6px' }, 'Parou no meio: ' + stop.message) : null,
      res.removed.length ? h('ul', { class: 'prune-res' }, res.removed.map(id => h('li', { class: 'mono' }, ip(tag(id))))) : null,
      res.failed.length ? h('ul', { class: 'prune-res bad' }, res.failed.map(f => h('li', null, h('span', { class: 'mono' }, ip(tag(f.id))), ' — ', f.error))) : null));
    toast('Limpeza de imagens: ' + res.removed.length + ' apagada(s).', res.failed.length > 0 || !!stop);
    onRemoved(res.removed);
  });
  upd();
  fill(work, h('div', { class: 'note' },
    h('p', { style: 'margin:0 0 6px' }, 'Sem uso por nenhum container (as protegidas ficam de fora). Total: ', h('b', null, fmtMB(r.total_mb)), '.'),
    h('table', { class: 'imgs' }, h('tbody', null, r.images.map((i, k) => h('tr', null,
      h('td', null, boxes[k]), h('td', { class: 'mono' }, i.tags ? ip(i.tags) : h('span', { class: 'muted' }, '(sem nome)')),
      h('td', { class: 'mono' }, i.id), h('td', null, fmtMB(i.size_mb)))))),
    h('div', { class: 'form-actions', style: 'display:flex;gap:8px;align-items:center;justify-content:space-between;margin-top:8px' }, sum, go)));
}

// sv() só grava atributos: os eventos de um elemento SVG clicável entram aqui.
function bindClick(el, fn) {
  el.setAttribute('role', 'button'); el.setAttribute('tabindex', 0);
  el.addEventListener('pointerdown', e => e.stopPropagation());
  el.addEventListener('click', e => { e.stopPropagation(); fn(); });
  el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } });
}

// Mapa: selo "▦ N" ao lado do servidor; expandido, os containers orbitam o nó em anéis
// (até 40 + um nó "+N"). Seguem o servidor: não se arrastam nem entram no filtro de redes.
const CTR_R = 14, CTR_MAX = 40;

const containersDe = s => (s && s.report && s.report.docker && s.report.docker.installed && s.report.docker.containers) || [];
const larguraDoSelo = qtd => 16 + ('▦ ' + qtd).length * 6.5;
// Arco na metade de cima (de 200° a 340°): embaixo ficam o nome/IP do servidor e, dos lados,
// os rótulos das ligações. Cada arco seguinte fica mais longe e cabe mais containers.
const CTR_A0 = Math.PI * 200 / 180, CTR_A1 = Math.PI * 340 / 180;
const cabeNoAnel = rad => Math.max(1, Math.floor((CTR_A1 - CTR_A0) * rad / 32) + 1);
// Ângulo e raio de cada item do leque, do anel de dentro para o de fora.
function pontosDoLeque(qtd) {
  const pts = [];
  for (let rad = NODE_R + 48; pts.length < qtd; rad += 34) {
    const k = Math.min(cabeNoAnel(rad), qtd - pts.length);
    for (let j = 0; j < k; j++) pts.push({ a: k === 1 ? -Math.PI / 2 : CTR_A0 + (CTR_A1 - CTR_A0) * j / (k - 1), rad });
  }
  return pts;
}
// Itens de um leque com os anéis completos e mais um de folga (até o tamanho máximo, que é fixo).
function lequeComReserva(qtd) {
  let cabem = 0, rad = NODE_R + 48;
  while (cabem < qtd) { cabem += cabeNoAnel(rad); rad += 34; }
  return Math.min(cabem + cabeNoAnel(rad), CTR_MAX + 1);
}
function drawOrbit(world, n, s, p, cs) {
  const open = map.ctrOpen.has(n.id);
  const toggle = () => {
    open ? map.ctrOpen.delete(n.id) : map.ctrOpen.add(n.id);
    try { localStorage.setItem('sentinela-ctr', JSON.stringify([...map.ctrOpen])); } catch (e) { /* sem storage */ }
    drawMap(); restoreFocus('b:' + n.id);
  };
  const label = '▦ ' + cs.length, bw = larguraDoSelo(cs.length);
  const badge = sv('g', { class: 'ctr-badge' + (open ? ' on' : ''), transform: `translate(${p.x - NODE_R - bw + 10},${p.y - NODE_R - 4})`,
    'aria-label': (open ? 'Recolher' : 'Expandir') + ' os ' + cs.length + ' containers de ' + n.name, 'aria-pressed': String(open) },
    sv('title', null, (open ? 'Recolher' : 'Expandir') + ' containers'),
    sv('rect', { width: bw, height: 18, rx: 9 }), sv('text', { x: bw / 2, y: 13 }, label));
  badge.dataset.fk = 'b:' + n.id;
  bindClick(badge, toggle);
  const wrap = sv('g'); // selo + órbita: o arraste do nó move este grupo junto
  world.append(wrap);
  if (!open) { wrap.append(badge); return wrap; }
  const list = cs.slice().sort(ctrSort), rest = list.length - CTR_MAX;
  const items = rest > 0 ? [...list.slice(0, CTR_MAX), null] : list;
  const layer = sv('g', { class: 'orbit' });
  pontosDoLeque(items.length).forEach(({ a, rad }, i) => {
    const c = items[i], x = p.x + Math.cos(a) * rad, y = p.y + Math.sin(a) * rad;
    const color = c ? ctrColor(c) : 'var(--muted)';
    const go = () => c ? openContainer(s, c.name) : (map.selected = s.id, map.ctr = null, drawMap(), drawSide());
    layer.append(sv('line', { x1: p.x + Math.cos(a) * NODE_R, y1: p.y + Math.sin(a) * NODE_R, x2: x - Math.cos(a) * CTR_R, y2: y - Math.sin(a) * CTR_R, class: 'cline' }));
    const g = sv('g', { class: 'cnode' + (c && map.selected === s.id && map.ctr === c.name ? ' sel' : ''), transform: `translate(${x},${y})`,
      'aria-label': c ? 'Container ' + c.name + ', ' + (CTR_STATE[c.state] || c.state) : 'Mais ' + rest + ' containers' },
      sv('title', null, c ? c.name + '\n' + (showIPs ? c.image : ipMask(c.image)) + '\n' + (CTR_STATE[c.state] || c.state) + (c.health ? ' · ' + (CTR_HEALTH[c.health] || c.health) : '') : 'Mais ' + rest + ' containers (ver no painel)'),
      sv('circle', { r: CTR_R, class: 'cbody', style: 'stroke:' + color }),
      c ? svIcon('docker', 0, 0, 14, color) : sv('text', { y: 4, class: 'cmore' }, '+' + rest));
    g.dataset.fk = 'o:' + s.id + ':' + (c ? c.name : '+');
    bindClick(g, go);
    layer.append(g);
  });
  wrap.append(layer, badge);
  return wrap;
}

// ---------- cadastro de serviços e redes ----------

function serviceModal(svc) {
  const edit = !!svc;
  const name = h('input', { type: 'text', maxlength: 60, value: edit ? svc.name : '', placeholder: 'ex.: PostgreSQL gerenciado, API de pagamentos, Cloudflare' });
  const kind = h('select', null, Object.entries(KIND_LABEL).filter(([k]) => k !== 'ssh').map(([k, v]) => h('option', { value: k, selected: edit && svc.kind === k }, v)));
  const host = h('input', { type: 'text', maxlength: 120, value: edit ? svc.host || '' : '', placeholder: 'opcional: IP ou endereço' });
  const port = h('input', { type: 'number', min: 0, max: 65535, value: edit && svc.port ? svc.port : '', placeholder: 'opcional' });
  const notes = h('input', { type: 'text', maxlength: 500, value: edit ? svc.notes || '' : '' });
  const err = h('div', { class: 'error', hidden: true });
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    try {
      const r = await gravar('POST', '/api/canvas/services', { id: edit ? svc.id : '', name: name.value, kind: kind.value, host: host.value, port: +port.value || 0, notes: notes.value });
      close(); toast(edit ? 'Serviço atualizado.' : 'Serviço adicionado ao mapa.'); map.selected = r.id; refresh();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('label', { class: 'field' }, h('span', null, 'Nome'), name),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Tipo'), kind), h('label', { class: 'field' }, h('span', null, 'Porta'), port)),
    h('label', { class: 'field' }, h('span', null, 'Endereço'), host),
    h('label', { class: 'field' }, h('span', null, 'Observações'), notes),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Serviço é algo que aparece no mapa mas o painel não acessa por SSH (banco gerenciado, CDN, API de terceiros, container…).'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, edit ? 'Salvar' : 'Adicionar')));
  const close = modal(edit ? 'Editar serviço' : 'Novo serviço', form);
}

function groupModal(g) {
  const edit = !!g;
  const name = h('input', { type: 'text', maxlength: 40, value: edit ? g.name : '', placeholder: 'ex.: Cloudflare Edge, Swarm overlay, VPC produção' });
  const kind = h('select', null, Object.entries(GROUP_KIND).map(([k, v]) => h('option', { value: k, selected: edit && g.kind === k }, v)));
  const cidr = h('input', { type: 'text', maxlength: 43, value: edit ? g.cidr || '' : '', placeholder: 'opcional, ex.: 10.0.0.0/16 (agrupa sozinho os servidores dessa faixa)' });
  const color = h('input', { type: 'color', value: edit && g.color ? g.color : GROUP_COLOR.vpc });
  kind.addEventListener('change', () => { if (!edit) color.value = GROUP_COLOR[kind.value]; });
  const err = h('div', { class: 'error', hidden: true });
  const groups = (map.data && map.data.canvas.groups) || [];
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    try { await gravar('POST', '/api/canvas/groups', { id: edit ? g.id : '', name: name.value, kind: kind.value, cidr: cidr.value, color: color.value }); close(); toast(edit ? 'Rede atualizada.' : 'Rede criada.'); refresh(); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('label', { class: 'field' }, h('span', null, 'Nome'), name),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Tipo'), kind), h('label', { class: 'field', style: 'flex:0 0 90px' }, h('span', null, 'Cor'), color)),
    h('label', { class: 'field' }, h('span', null, 'Faixa (CIDR)'), cidr),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Para pôr um servidor ou serviço numa rede, selecione-o no mapa e escolha a rede no painel lateral.'),
    !edit && groups.length ? h('details', null, h('summary', null, 'Redes existentes'), h('ul', { class: 'conn-list' }, groups.map(x => h('li', null,
      h('i', { class: 'dot', style: 'background:' + (x.color || GROUP_COLOR[x.kind]) }), h('span', null, x.name),
      h('button', { class: 'btn small', type: 'button', onclick: () => { close(); groupModal(x); } }, 'Editar'),
      h('button', { class: 'btn small danger', type: 'button', onclick: async () => {
        if (!confirm('Apagar a rede "' + x.name + '"? Os nós continuam no mapa.')) return;
        try { await gravar('DELETE', '/api/canvas/groups/' + x.id.replace('grp:', '')); close(); refresh(); } catch (ex) { toast(ex.message, true); }
      } }, 'Apagar'))))) : null,
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, edit ? 'Salvar' : 'Criar rede')));
  const close = modal(edit ? 'Editar rede' : 'Nova rede', form);
}

// ---------- quadros (retângulos coloridos atrás dos nós) ----------
// Só desenho: separam servidores visualmente, como as notas do n8n. O conteúdo é do usuário:
// vai sempre por textContent/h()/sv(), nunca por innerHTML.

const NOTE_COLORS = ['#4cc2ff', '#3fb950', '#d29922', '#f85149', '#a371f7', '#e879b9', '#8b98a8'];
const NOTE_W = 420, NOTE_H = 280, NOTE_MINW = 160, NOTE_MINH = 120, NOTE_MAX = 6000;
const NOTE_PAD = 16, NOTE_LH = 18;
const NOTE_FONT = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
const notesOf = () => (map.data && map.data.canvas.notes) || [];
const noteColor = c => /^#[0-9a-f]{6}$/i.test(c) ? c : NOTE_COLORS[6];
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

// Largura de um texto no tamanho do quadro (canvas 2D; sem ele, estimativa por caractere).
let measureCtx;
function textWidth(str, font) {
  if (measureCtx === undefined) { try { measureCtx = document.createElement('canvas').getContext('2d'); } catch (e) { measureCtx = null; } }
  if (!measureCtx) return str.length * 7.2;
  measureCtx.font = font; return measureCtx.measureText(str).width;
}
const NOTE_TITLE_FONT = '700 15px ' + NOTE_FONT, NOTE_TEXT_FONT = '13px ' + NOTE_FONT;
// Quebra o texto em linhas que cabem em maxW; respeita as quebras do usuário e parte palavras maiores que a linha.
function wrapText(text, maxW, font) {
  const lines = [];
  for (const para of String(text).split('\n')) {
    let cur = '';
    for (const word of para.split(' ')) {
      const trial = cur ? cur + ' ' + word : word;
      if (textWidth(trial, font) <= maxW) { cur = trial; continue; }
      if (cur) lines.push(cur);
      cur = '';
      if (textWidth(word, font) <= maxW) { cur = word; continue; }
      for (const ch of word) { // palavra sem espaço maior que a linha
        if (cur && textWidth(cur + ch, font) > maxW) { lines.push(cur); cur = ch; } else cur += ch;
      }
    }
    lines.push(cur);
  }
  return lines;
}
function ellipsize(str, maxW, font) {
  if (textWidth(str, font) <= maxW) return str;
  let t = Array.from(str);
  while (t.length && textWidth(t.join('') + '…', font) > maxW) t.pop();
  return t.join('').trimEnd() + '…';
}
// Medidas do cabeçalho (título + texto) para uma largura: usadas no desenho e no Organizar.
function noteHead(nt, w) {
  const maxW = w - 2 * NOTE_PAD, title = nt.title ? ellipsize(nt.title, maxW, NOTE_TITLE_FONT) : '';
  const lines = nt.text ? wrapText(nt.text, maxW, NOTE_TEXT_FONT) : [];
  const first = title ? 54 : 30;
  const last = lines.length ? first + (lines.length - 1) * NOTE_LH : title ? 30 : 0;
  return { title, lines, first, height: last ? last + 22 : NOTE_PAD };
}

function notesBounds() {
  const l = notesOf();
  if (!l.length) return null;
  const x0 = Math.min(...l.map(n => n.x)) - 40, y0 = Math.min(...l.map(n => n.y)) - 40;
  return { x: x0, y: y0, w: Math.max(...l.map(n => n.x + n.w)) + 40 - x0, h: Math.max(...l.map(n => n.y + n.h)) + 40 - y0 };
}

// Preenche o conteúdo do quadro (retângulo, textos e alça) para o tamanho atual; também usado ao redimensionar.
function paintNote(g, nt) {
  const hd = noteHead(nt, nt.w);
  const room = Math.max(0, Math.floor((nt.h - 22 - hd.first) / NOTE_LH) + 1); // linhas que cabem na altura
  let lines = hd.lines;
  if (lines.length > room) { lines = lines.slice(0, room); if (room) lines[room - 1] = ellipsize(lines[room - 1] + '…', nt.w - 2 * NOTE_PAD, NOTE_TEXT_FONT); }
  fill(g,
    sv('title', null, (nt.title || 'Quadro') + ' · arraste para mover, clique para editar'),
    sv('rect', { class: 'note-bg', width: nt.w, height: nt.h, rx: 14 }),
    hd.title ? sv('text', { class: 'note-title', x: NOTE_PAD, y: 30 }, hd.title) : null,
    lines.length ? sv('text', { class: 'note-text', x: NOTE_PAD, y: hd.first }, lines.map((l, i) => sv('tspan', { x: NOTE_PAD, dy: i ? NOTE_LH : 0 }, l))) : null,
    sv('g', { class: 'note-handle', transform: `translate(${nt.w - 22},${nt.h - 22})` },
      sv('title', null, 'Arraste para redimensionar'),
      sv('rect', { width: 22, height: 22, fill: 'transparent' }),
      sv('path', { d: 'M17 7L7 17 M17 12L12 17' })));
}

function drawNote(nt) {
  const g = sv('g', { class: 'note', style: '--note:' + noteColor(nt.color), transform: `translate(${nt.x},${nt.y})`, tabindex: 0, role: 'button',
    'data-fk': 'q:' + nt.id, 'aria-label': 'Quadro ' + (nt.title || 'sem título') + (nt.text ? ': ' + nt.text.replace(/\s+/g, ' ').slice(0, 120) : '') + '. Enter para editar' });
  paintNote(g, nt);
  g.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); noteModal(nt); } });
  g.addEventListener('pointerdown', e => {
    if (e.button || map.linking) return;
    e.stopPropagation();
    if (e.target.closest('.note-handle')) resizeNote(g, nt, e); else dragNote(g, nt, e);
  });
  return g;
}

const noteGeo = ({ id, x, y, w, h }) => ({ id, x, y, w, h });

// Grava um quadro; devolve o que o servidor guardou. Em falha, avisa e devolve null.
async function saveNote(nt) {
  try { return await gravar('POST', '/api/canvas/notes', nt); } catch (e) { toast('Não salvei o quadro: ' + e.message, true); return null; }
}

// Arrastar o quadro leva junto os nós cujo centro estava dentro dele no início do gesto.
// Abaixo de 4 px conta como clique (abre a edição). Só grava depois de soltar, quadro e nós juntos; se
// falhar, todos voltam para onde estavam (a tela não fica diferente do que está salvo).
function dragNote(g, nt, e) {
  const start = { x: e.clientX, y: e.clientY }, orig = { x: nt.x, y: nt.y };
  const inside = [...model().nodes.keys()].filter(id => {
    const p = map.pos[id];
    return p && map.shown && map.shown.has(id) && p.x >= nt.x && p.x <= nt.x + nt.w && p.y >= nt.y && p.y <= nt.y + nt.h;
  });
  const els = new Map([...map.world.querySelectorAll('.mnode')].map(el => [el.dataset.fk, el]));
  const before = new Map(inside.map(id => [id, { p: { ...map.pos[id] }, pinned: map.pinned.has(id), dirty: map.dirtyPos[id] }]));
  let moved = false;
  const move = ev => {
    const dx = (ev.clientX - start.x) / map.view.k, dy = (ev.clientY - start.y) / map.view.k;
    if (!moved && Math.abs(dx) + Math.abs(dy) < 4) return;
    moved = true;
    nt.x = clamp(Math.round(orig.x + dx), -1e5, 1e5); nt.y = clamp(Math.round(orig.y + dy), -1e5, 1e5);
    g.setAttribute('transform', `translate(${nt.x},${nt.y})`);
    g.classList.add('dragging');
    for (const id of inside) {
      const b = before.get(id).p;
      map.pos[id] = { x: Math.round(b.x + nt.x - orig.x), y: Math.round(b.y + nt.y - orig.y) };
      const el = els.get('n:' + id);
      if (el) {
        el.setAttribute('transform', `translate(${map.pos[id].x},${map.pos[id].y})`);
        if (el.orbit) el.orbit.setAttribute('transform', `translate(${map.pos[id].x - b.x},${map.pos[id].y - b.y})`);
      }
    }
  };
  gesto(g, e, move, async ev => {
    if (!moved) { if (ev.type === 'pointerup') noteModal(nt); return; }
    inside.forEach(id => { map.pinned.add(id); }); // senão o autoLayout do próximo desenho os leva embora
    drawMap();
    const pos = {};
    inside.forEach(id => { pos[id] = map.pos[id]; delete map.dirtyPos[id]; }); // vão junto com o quadro
    try { await gravar('PUT', '/api/canvas/layout', { pos, notes: [noteGeo(nt)] }); }
    catch (err) {
      toast('Não salvei o quadro: ' + err.message, true);
      nt.x = orig.x; nt.y = orig.y;
      for (const [id, b] of before) {
        map.pos[id] = b.p;
        if (!b.pinned) map.pinned.delete(id);
        if (b.dirty) { map.dirtyPos[id] = b.dirty; clearTimeout(posTimer); posTimer = setTimeout(savePositions, 600); }
      }
      drawMap(); refresh();
    }
  });
}

// Alça do canto inferior direito: muda só o tamanho; os nós não se mexem.
function resizeNote(g, nt, e) {
  const start = { x: e.clientX, y: e.clientY }, orig = { w: nt.w, h: nt.h };
  let moved = false;
  gesto(g, e, ev => {
    const dx = (ev.clientX - start.x) / map.view.k, dy = (ev.clientY - start.y) / map.view.k;
    if (!moved && Math.abs(dx) + Math.abs(dy) < 4) return;
    moved = true;
    nt.w = clamp(Math.round(orig.w + dx), NOTE_MINW, NOTE_MAX); nt.h = clamp(Math.round(orig.h + dy), NOTE_MINH, NOTE_MAX);
    paintNote(g, nt);
  }, async () => {
    if (moved && !await saveNote({ ...nt })) { nt.w = orig.w; nt.h = orig.h; paintNote(g, nt); }
  });
}

// ---------- organizar ----------
// O cálculo é feito por funções puras (entram nós, posições e quadros; saem posições e quadros), que rodam
// no Node sem navegador. head(nt, w) é a altura do cabeçalho do quadro; caixa(nó), o espaço que ele ocupa;
// area(rede, membros, posições), o retângulo da rede. Quem está numa rede anda em bloco com os outros membros
// dela: o bloco entra na grade como uma peça só, do tamanho da área, e por isso ninguém de fora cai dentro.

const porTipo = (a, b) => TYPE_ORDER[a.type] - TYPE_ORDER[b.type] || a.name.localeCompare(b.name);
const porNome = (a, b) => a.name.localeCompare(b.name, 'pt-BR', { numeric: true, sensitivity: 'base' }) || (a.id < b.id ? -1 : 1);
const colunasDaGrade = n => Math.min(n, 28, Math.max(2, Math.ceil(Math.sqrt(n * 1.6))));

// Dono de cada nó: o quadro de cima (o último da lista) que contém o centro dele.
function donosDosNos(nodes, pos, notes) {
  const dono = new Map();
  for (const n of nodes) {
    const p = pos[n.id];
    if (!p) continue;
    for (const nt of notes) if (p.x >= nt.x && p.x <= nt.x + nt.w && p.y >= nt.y && p.y <= nt.y + nt.h) dono.set(n.id, nt.id);
  }
  return dono;
}

// Peças de uma arrumação: um nó solto, ou uma rede com os membros já arrumados por dentro(). Cada uma tem a caixa
// em volta da âncora (o nó; na rede, o meio dos membros na altura da primeira linha) e a margem que pede do quadro.
function pecas(nodes, { caixa, area }, dentro) {
  const feitas = new Set(), out = [];
  for (const n of nodes) {
    if (!n.group) { out.push({ id: n.id, rel: { [n.id]: { x: 0, y: 0 } }, caixa: caixa(n), margem: margem(caixa(n)) }); continue; }
    if (feitas.has(n.group)) continue;
    feitas.add(n.group);
    const mem = nodes.filter(m => m.group === n.group), pos = dentro(mem), ps = Object.values(pos);
    const ax = Math.round((Math.min(...ps.map(p => p.x)) + Math.max(...ps.map(p => p.x))) / 2), ay = Math.min(...ps.map(p => p.y));
    const rel = deslocar(pos, -ax, -ay), r = area(n.group, mem, rel), c = { l: -r.x0, r: r.x1, t: -r.y0, b: r.y1 };
    out.push({ id: n.group, rel, caixa: c, margem: c });
  }
  return out;
}
const soNos = (nodes, caixa) => nodes.map(n => ({ id: n.id, rel: { [n.id]: { x: 0, y: 0 } }, caixa: caixa(n), margem: margem(caixa(n)) }));
// Posição dos nós de cada peça já colocada (x, y) e o retângulo que elas pedem, com as margens.
const posDasPecas = ps => Object.assign({}, ...ps.map(p => deslocar(p.rel, p.x, p.y)));
const retDasPecas = ps => unir(ps.map(p => noLugar(p.margem, p)));

// Coloca as peças, na ordem, numa grade de cols colunas.
function emGrade(ps, cols) {
  ps.forEach((p, i) => { p.c = i % cols; p.l = Math.floor(i / cols); });
  const X = passos(ps, 'c', 'l', 'r', CW, GX), Y = passos(ps, 'l', 't', 'b', RH, GY);
  ps.forEach(p => { p.x = X[p.c]; p.y = Y[p.l]; });
  return ps;
}
// A grade de um grupo de nós na ordem cmp, com as redes em bloco (no lugar do primeiro membro). max: largura que não pode passar.
function gradeDe(nodes, cmp, medidas, max = Infinity) {
  const l = [...nodes].sort(cmp);
  const ps = pecas(l, medidas, mem => posDasPecas(emGrade(soNos(mem, medidas.caixa), colunasDaGrade(mem.length))));
  let cols = colunasDaGrade(ps.length);
  for (; ; cols--) { emGrade(ps, cols); const r = retDasPecas(ps); if (cols <= 1 || r.x1 - r.x0 <= max) return ps; }
}

// Por tipo e Por nome: cada quadro fica com os nós que já estavam dentro dele (em grade, na ordem cmp),
// encolhe/cresce para caber nós + título/texto, os quadros se alinham em linhas sem se sobrepor, e os nós de
// fora (arrumados por fora(), em qualquer origem) vão para baixo deles.
function arrumarEmGrade(nodes, pos, notes, { cmp, fora, head, caixa, area }) {
  const GAP = 80, MAXW = 2600;
  const dono = donosDosNos(nodes, pos, notes);
  const newPos = {}, geo = {};
  const order = [...notes].sort((a, b) => Math.round(a.y / 200) - Math.round(b.y / 200) || a.x - b.x);
  let cx = 0, cy = 0, rowH = 0;
  for (const nt of order) {
    const mem = nodes.filter(n => dono.get(n.id) === nt.id);
    const ps = mem.length ? gradeDe(mem, cmp, { caixa, area }, NOTE_MAX - 2 * NOTE_PAD) : [];
    const r = retDasPecas(ps), innerW = r ? r.x1 - r.x0 : 0;
    const w = clamp(Math.ceil(Math.max(300, innerW + 2 * NOTE_PAD)), NOTE_MINW, NOTE_MAX);
    const hd = head(nt, w), need = hd + (r ? r.y1 - r.y0 : 0) + NOTE_PAD;
    const hgt = r ? clamp(Math.ceil(need), NOTE_MINH, NOTE_MAX) : clamp(Math.max(nt.h, Math.ceil(need)), NOTE_MINH, NOTE_MAX);
    const wFinal = r ? w : clamp(Math.max(nt.w, 300), NOTE_MINW, NOTE_MAX);
    if (cx > 0 && cx + wFinal > MAXW) { cx = 0; cy += rowH + GAP; rowH = 0; }
    geo[nt.id] = { x: cx, y: cy, w: wFinal, h: hgt };
    if (r) Object.assign(newPos, inteiras(deslocar(posDasPecas(ps), cx + (wFinal - innerW) / 2 - r.x0, cy + hd - r.y0)));
    cx += wFinal + GAP; rowH = Math.max(rowH, hgt);
  }
  const rest = nodes.filter(n => !dono.has(n.id));
  if (rest.length) {
    const got = fora(rest), l = rest.filter(n => got[n.id]);
    const redes = [...new Set(l.map(n => n.group).filter(Boolean))].map(g => area(g, l.filter(n => n.group === g), got));
    const r = unir([...l.map(n => noLugar(margem(caixa(n)), got[n.id])), ...redes]);
    const y = notes.length ? Math.max(...Object.values(geo).map(q => q.y + q.h)) + GAP : 0;
    Object.assign(newPos, inteiras(deslocar(Object.fromEntries(l.map(n => [n.id, got[n.id]])), -r.x0, y - r.y0)));
  }
  return { pos: newPos, notes: geo };
}
const inteiras = pos => Object.fromEntries(Object.entries(pos).map(([id, p]) => [id, { x: Math.round(p.x), y: Math.round(p.y) }]));

// Agrupa valores próximos (até tol do primeiro do grupo) e devolve o número do grupo de cada id, em ordem.
function faixas(ids, val, tol) {
  const out = new Map();
  let k = -1, ini = -Infinity;
  [...ids].sort((a, b) => val(a) - val(b)).forEach(id => {
    if (val(id) - ini > tol) { k++; ini = val(id); }
    out.set(id, k);
  });
  return out;
}

// Endireita as peças (que chegam com x, y de agora) numa grade a partir da primeira, sem trocar a ordem
// esquerda-direita e cima-baixo. Célula ocupada, ou onde a peça bate em algo fixo, empurra para a próxima coluna.
function endireitar(ps, bate = () => false) {
  const porId = new Map(ps.map(p => [p.id, p])), ids = [...porId.keys()];
  const x0 = Math.min(...ps.map(p => p.x)), y0 = Math.min(...ps.map(p => p.y));
  const col = faixas(ids, id => porId.get(id).x, CW / 2), lin = faixas(ids, id => porId.get(id).y, RH / 2);
  const ordem = [...ps].sort((a, b) => lin.get(a.id) - lin.get(b.id) || col.get(a.id) - col.get(b.id) || a.x - b.x || a.y - b.y || (a.id < b.id ? -1 : 1));
  ordem.forEach(p => { p.min = col.get(p.id); p.l = lin.get(p.id); });
  const Y = passos(ps, 'l', 't', 'b', RH, GY);
  for (;;) { // cada volta empurra pelo menos uma peça para a direita: acaba quando todas passam do que é fixo
    const usadas = new Set();
    ordem.forEach(p => { p.c = p.min; while (usadas.has(p.c + ',' + p.l)) p.c++; usadas.add(p.c + ',' + p.l); });
    const X = passos(ps, 'c', 'l', 'r', CW, GX);
    ps.forEach(p => { p.x = Math.round(x0 + X[p.c]); p.y = Math.round(y0 + Y[p.l]); });
    const ruins = ps.filter(bate);
    if (!ruins.length) return ps;
    ruins.forEach(p => { p.min = p.c + 1; });
  }
}
// Peças de um grupo de nós nas posições de agora; os membros de cada rede já saem endireitados entre si.
function pecasNoLugar(nodes, pos, { caixa, area }) {
  const ps = pecas(nodes, { caixa, area }, mem => posDasPecas(endireitar(soNos(mem, caixa).map(p => ({ ...p, ...pos[p.id] })))));
  ps.forEach(p => {
    const at = Object.keys(p.rel).map(id => pos[id]), xs = at.map(q => q.x);
    p.x = (Math.min(...xs) + Math.max(...xs)) / 2; p.y = Math.min(...at.map(q => q.y));
  });
  return ps;
}

// Alinha topo e esquerda dos quadros quase alinhados e afasta (para a direita ou para baixo, o que for
// mais perto) os que se sobrepõem. No resultado, dois topos (ou esquerdas) são iguais ou distam mais que TOL.
function alinharQuadros(rects) {
  const TOL = 60, FOLGA = 20;
  const porId = new Map(rects.map(r => [r.id, r]));
  const lin = faixas([...porId.keys()], id => porId.get(id).y, TOL);
  const postos = [];
  const encaixa = (v, vals) => { const p = vals.find(p => Math.abs(p - v) <= TOL); return p === undefined ? v : p; };
  const avanca = (v, vals) => { // só para a frente, para o afastamento terminar
    for (let p; (p = vals.find(p => p !== v && Math.abs(p - v) <= TOL)) !== undefined;) v = p > v ? p : p + TOL + 1;
    return v;
  };
  for (const r of [...rects].sort((a, b) => lin.get(a.id) - lin.get(b.id) || a.x - b.x || a.y - b.y || (a.id < b.id ? -1 : 1))) {
    const xs = postos.map(p => p.x), ys = postos.map(p => p.y);
    let x = encaixa(r.x, xs), y = encaixa(r.y, ys);
    for (let hit; (hit = postos.find(p => x < p.x + p.w && p.x < x + r.w && y < p.y + p.h && p.y < y + r.h));) {
      const dx = hit.x + hit.w + FOLGA - x, dy = hit.y + hit.h + FOLGA - y;
      if (dx <= dy) x = avanca(x + dx, xs); else y = avanca(y + dy, ys);
    }
    postos.push({ id: r.id, x, y, w: r.w, h: r.h });
  }
  return new Map(postos.map(({ id, ...g }) => [id, g]));
}

function alinharUmaVez(nodes, pos, notes, { head, caixa, area }) {
  const dono = donosDosNos(nodes, pos, notes);
  const rel = new Map(); // posição dos nós em relação ao canto do quadro
  const blocos = notes.map(nt => {
    const mem = nodes.filter(n => dono.get(n.id) === nt.id);
    let { w, h } = nt;
    if (mem.length) {
      const ps = pecasNoLugar(mem, pos, { caixa, area });
      const r = retDasPecas(endireitar(ps));
      const dx = Math.ceil(Math.max(NOTE_PAD - r.x0, -nt.x)), dy = Math.ceil(Math.max(Math.ceil(head(nt, nt.w)) - r.y0, -nt.y));
      rel.set(nt.id, deslocar(posDasPecas(ps), dx, dy));
      // o quadro só cresce, se precisar
      w = clamp(Math.ceil(Math.max(w, r.x1 + dx + NOTE_PAD)), NOTE_MINW, NOTE_MAX);
      h = clamp(Math.ceil(Math.max(h, r.y1 + dy + NOTE_PAD)), NOTE_MINH, NOTE_MAX);
    }
    return { id: nt.id, x: nt.x, y: nt.y, w, h };
  });
  const geo = alinharQuadros(blocos), newPos = {};
  for (const [nid, got] of rel) Object.assign(newPos, inteiras(deslocar(got, geo.get(nid).x, geo.get(nid).y)));
  const rest = nodes.filter(n => !dono.has(n.id) && pos[n.id]);
  if (rest.length) {
    const rects = [...geo.values()].map(r => ({ x0: r.x - GX, y0: r.y - GY, x1: r.x + r.w + GX, y1: r.y + r.h + GY }));
    Object.assign(newPos, inteiras(posDasPecas(endireitar(pecasNoLugar(rest, pos, { caixa, area }), p => rects.some(r => cruzam(noLugar(p.caixa, p), r))))));
  }
  return { pos: newPos, notes: Object.fromEntries(geo) };
}

// Alinhar colunas e linhas: repete o passo até parar de mudar (desviar de um quadro pode deixar uma coluna
// vazia, que o passo seguinte fecha), para uma segunda aplicação não mexer em nada.
function alinhar(nodes, pos, notes, medidas) {
  let atual = notes, p = pos, out, antes;
  for (let i = 0; i < 10; i++) {
    out = alinharUmaVez(nodes, p, atual, medidas);
    p = { ...p, ...out.pos }; atual = atual.map(nt => ({ ...nt, ...out.notes[nt.id] }));
    const agora = JSON.stringify([nodes.map(n => p[n.id]), atual.map(n => [n.x, n.y, n.w, n.h])]);
    if (agora === antes) break;
    antes = agora;
  }
  return out;
}

// Os nós de fora dos quadros em "Por tipo": o autoLayout só com eles, como se nenhum estivesse fixo.
function foraPorTipo(rest, groups, edges) {
  const nodes = new Map(rest.map(n => [n.id, n]));
  const savePos = map.pos, savePin = map.pinned;
  map.pos = {}; map.pinned = new Set();
  try { autoLayout(nodes, groups, edges.filter(e => nodes.has(e.from) && nodes.has(e.to))); return map.pos; }
  finally { map.pos = savePos; map.pinned = savePin; }
}

// modo: 'tipo', 'nome' ou 'alinhar'. "Por tipo" sem quadros só solta as posições (o autoLayout alinha);
// o resto grava tudo como fixo, de uma vez, antes de mexer na tela. Dá para desfazer.
async function organizar(modo) {
  clearTimeout(posTimer); await savePositions();
  const { nodes, groups, edges } = model();
  const notes = notesOf(), oldFixed = new Set(map.pinned), oldPos = {};
  for (const id of nodes.keys()) if (map.pos[id]) oldPos[id] = { x: map.pos[id].x, y: map.pos[id].y };

  if (modo === 'tipo' && !notes.length) {
    const prev = {}, reset = {};
    map.pinned.forEach(id => { if (map.pos[id]) prev[id] = { x: map.pos[id].x, y: map.pos[id].y }; reset[id] = { x: 0, y: 0, reset: true }; });
    try { if (Object.keys(reset).length) await gravar('PUT', '/api/canvas/pos', reset); } catch (e) { toast(e.message, true); return; }
    if (Object.keys(prev).length) { map.undoPos = prev; map.undoNotes = null; map.undoFree = null; }
    map.pinned.clear(); map.pos = {};
    if (map.data) map.data.canvas.pos = {};
    drawMap(); fitView(true);
    return;
  }

  const lista = [...nodes.values()].filter(n => map.pos[n.id]);
  const medidas = { head: (nt, w) => noteHead(nt, w).height, ...medidasDoMapa(groups) };
  const res = modo === 'alinhar' ? alinhar(lista, oldPos, notes, medidas)
    : arrumarEmGrade(lista, oldPos, notes, { ...medidas, cmp: modo === 'nome' ? porNome : porTipo,
      fora: modo === 'nome' ? rest => posDasPecas(gradeDe(rest, porNome, medidas)) : rest => foraPorTipo(rest, groups, edges) });
  const newPos = res.pos;
  Object.keys(newPos).forEach(id => { if (Math.abs(newPos[id].x) > 1e5 || Math.abs(newPos[id].y) > 1e5) delete newPos[id]; });

  // desfazer guarda só o que mudou; sem mudança nenhuma, não grava e mantém o desfazer anterior
  const prev = {};
  oldFixed.forEach(id => { const a = oldPos[id], b = newPos[id]; if (a && b && (a.x !== b.x || a.y !== b.y)) prev[id] = a; });
  const free = Object.keys(newPos).filter(id => !oldFixed.has(id));
  const mudados = notes.filter(o => { const r = res.notes[o.id]; return o.x !== r.x || o.y !== r.y || o.w !== r.w || o.h !== r.h; }).map(o => ({ ...o }));
  if (!Object.keys(prev).length && !free.length && !mudados.length) { toast('Já está arrumado.'); return; }

  try { await gravar('PUT', '/api/canvas/layout', { pos: newPos, notes: notes.map(nt => ({ id: nt.id, ...res.notes[nt.id] })) }); }
  catch (e) { toast('Não consegui organizar: ' + e.message, true); refresh(); return; }
  map.undoPos = prev; map.undoFree = free; map.undoNotes = mudados;
  notes.forEach(nt => Object.assign(nt, res.notes[nt.id]));
  map.dirtyPos = {}; map.pinned = new Set(Object.keys(newPos));
  map.pos = { ...newPos }; map.data.canvas.pos = { ...newPos };
  drawMap(); fitView(true);
}

function noteModal(nt) {
  const edit = !!nt;
  const title = h('input', { type: 'text', maxlength: 60, value: edit ? nt.title : '', placeholder: 'ex.: Produção' });
  const text = h('textarea', { maxlength: 500, rows: 5, placeholder: 'opcional, até 500 caracteres (Enter quebra a linha)' });
  text.value = edit ? nt.text : '';
  let cor = edit ? noteColor(nt.color).toLowerCase() : NOTE_COLORS[0];
  const custom = h('input', { type: 'color', value: cor, 'aria-label': 'Outra cor', title: 'Outra cor' });
  const marca = () => swatches.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.cor === cor)));
  const swatches = NOTE_COLORS.map(c => h('button', { type: 'button', class: 'swatch', 'data-cor': c, style: 'background:' + c, title: c, 'aria-label': 'Cor ' + c,
    onclick: () => { cor = c; custom.value = c; marca(); } }));
  custom.addEventListener('input', () => { cor = custom.value; marca(); });
  marca();
  const err = h('div', { class: 'error', hidden: true });
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    let c = { x: 0, y: 0 };
    if (!edit && map.view && map.el) { // nasce no centro da vista atual
      const r = map.el.stage.getBoundingClientRect();
      c = { x: (r.width / 2 - map.view.x) / map.view.k, y: (r.height / 2 - map.view.y) / map.view.k };
    }
    const body = edit ? { ...nt, title: title.value, text: text.value, color: cor }
      : { title: title.value, text: text.value, color: cor, x: Math.round(c.x - NOTE_W / 2), y: Math.round(c.y - NOTE_H / 2), w: NOTE_W, h: NOTE_H };
    try { await gravar('POST', '/api/canvas/notes', body); close(); toast(edit ? 'Quadro atualizado.' : 'Quadro criado.'); refresh(); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('label', { class: 'field' }, h('span', null, 'Título'), title),
    h('label', { class: 'field' }, h('span', null, 'Texto'), text),
    h('div', { class: 'field' }, h('span', { style: 'display:block;font-size:12.5px;color:var(--muted);margin-bottom:4px' }, 'Cor'),
      h('div', { class: 'swatches', role: 'group', 'aria-label': 'Cor do quadro' }, swatches, h('span', { class: 'swatch-custom' }, custom))),
    err, h('div', { class: 'form-actions' },
      edit ? h('button', { class: 'btn danger', type: 'button', style: 'margin-right:auto', onclick: async () => {
        if (!confirm('Apagar o quadro "' + (nt.title || 'sem título') + '"? Os servidores continuam no mapa.')) return;
        try { await gravar('DELETE', '/api/canvas/notes/' + nt.id.replace('note:', '')); close(); toast('Quadro apagado.'); refresh(); } catch (ex) { toast(ex.message, true); }
      } }, 'Apagar') : null,
      h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, edit ? 'Salvar' : 'Criar quadro')));
  const close = modal(edit ? 'Editar quadro' : 'Novo quadro', form);
}

boot();
