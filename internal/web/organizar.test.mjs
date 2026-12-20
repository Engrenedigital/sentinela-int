// node --test internal/web/  — o Organizar do mapa, medido no que foi DESENHADO (não no que o cálculo diz).
// Roda app.js + canvas.js de verdade num DOM mínimo: cada teste organiza, lê a árvore do SVG e compara as caixas.
// Sem dependências. Dados fictícios, no formato de /api/servers e /api/netmap.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const fonte = f => readFileSync(new URL('./static/' + f, import.meta.url), 'utf8');
const FONTES = ['app.js', 'canvas.js'].map(f => [f, fonte(f)]);

// ---------- DOM mínimo ----------

class No {}
class Texto extends No { constructor(t) { super(); this.textContent = t; } }
class El extends No {
  constructor(tag) { super(); this.tagName = tag; this.attrs = {}; this.children = []; this.style = {}; this.ouv = {}; this.value = ''; }
  get dataset() {
    const el = this, nome = k => 'data-' + k.replace(/[A-Z]/g, c => '-' + c.toLowerCase());
    return new Proxy({}, { get: (_, k) => el.attrs[nome(k)], set: (_, k, v) => { el.attrs[nome(k)] = String(v); return true; } });
  }
  set className(v) { this.attrs.class = v; } get className() { return this.attrs.class || ''; }
  get classList() {
    const el = this, l = () => el.className.split(/\s+/).filter(Boolean);
    return { add: c => { if (!l().includes(c)) el.className = [...l(), c].join(' '); }, remove: c => { el.className = l().filter(x => x !== c).join(' '); },
      contains: c => l().includes(c), toggle: c => { l().includes(c) ? this.classList.remove(c) : this.classList.add(c); } };
  }
  setAttribute(k, v) { this.attrs[k] = String(v); } getAttribute(k) { return this.attrs[k] ?? null; } removeAttribute(k) { delete this.attrs[k]; }
  append(...k) { for (const x of k) { const n = x instanceof No ? x : new Texto(String(x)); n.parentElement = this; this.children.push(n); } }
  replaceChildren(...k) { this.children = []; this.append(...k); }
  remove() { if (this.parentElement) this.parentElement.children = this.parentElement.children.filter(c => c !== this); }
  get firstChild() { return this.children[0] || null; } get firstElementChild() { return this.children.find(c => c instanceof El) || null; }
  set textContent(v) { this.children = [new Texto(v)]; } get textContent() { return this.children.map(c => c.textContent).join(''); }
  addEventListener(t, f) { (this.ouv[t] ||= []).push(f); } removeEventListener(t, f) { this.ouv[t] = (this.ouv[t] || []).filter(x => x !== f); }
  setPointerCapture() {} focus() {} matches() { return false; } closest() { return null; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 1900, height: 950 }; }
  getContext() { return { font: '', measureText(s) { return { width: larguraTexto(s, parseFloat(/([\d.]+)px/.exec(this.font)[1])) }; } }; }
  *todos() { for (const c of this.children) if (c instanceof El) { yield c; yield* c.todos(); } }
  querySelectorAll(sel) {
    const ok = sel.split(',').map(s => s.trim()).map(s => s.startsWith('.') ? e => e.classList.contains(s.slice(1)) : s === '[data-fk]' ? e => 'data-fk' in e.attrs : e => e.tagName === s);
    return [...this.todos()].filter(e => ok.some(f => f(e)));
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const larguraTexto = (s, px) => [...s].length * px * 0.6;

// ---------- painel ----------

const container = i => ({ name: 'app-' + i, image: 'exemplo/app:1', state: i % 5 ? 'running' : 'exited' });
// s: {nome: containers}; redes: {cidr: [nomes]}
function dados({ servidores, redes = {}, quadros = [], pos = {}, links = [] }) {
  const cidrs = Object.keys(redes);
  const srv = Object.entries(servidores).map(([name, n], i) => ({ id: 's' + i, name, status: 'online', tags: [], notes: '', score: { value: 80 },
    report: { collected_at: '2026-12-19T12:00:00Z', docker: { installed: true, containers: Array.from({ length: n }, (_, k) => container(k)) } } }));
  return { srv,
    mapa: { nodes: srv.map((s, i) => ({ id: s.id, name: s.name, known: true, status: 'online', ips: ['203.0.113.' + (i + 1)], networks: cidrs.filter(c => redes[c].includes(s.name)) })),
      networks: cidrs, edges: [], canvas: { pos, services: [], links: links.map(([a, b], i) => ({ id: 'lnk:' + i, from: a, to: b, port: 5432, protocol: 'tcp' })), groups: [], node_net: {}, notes: quadros } } };
}
// Mistura de propósito: muitos containers, poucos e nenhum.
const SERVIDORES = { build: 50, 'teste-1': 20, 'teste-2': 5, loja: 25, relatorios: 20, grande: 180, metricas: 40, interno: 4, dns: 0, proxy: 0, copia: 0, email: 0 };
const UMA = { '10.8.0.0/24': ['interno'] };
const DUAS = { '10.8.0.0/24': ['interno', 'build'], '192.168.50.0/24': ['teste-2', 'relatorios', 'grande'] };

async function painel(d, { abertos = d.srv.map(s => s.id) } = {}) {
  const corpo = new El('body'), porId = { app: new El('div'), toasts: new El('div') };
  corpo.append(porId.app, porId.toasts);
  const guarda = { 'sentinela-ctr': JSON.stringify(abertos) };
  const gravados = [];
  const doc = { body: corpo, activeElement: null, getElementById: id => porId[id] || null, createElement: t => new El(t), createElementNS: (_, t) => new El(t),
    createTextNode: t => new Texto(t), addEventListener() {}, removeEventListener() {}, querySelectorAll: s => corpo.querySelectorAll(s), querySelector: s => corpo.querySelector(s) };
  const ctx = vm.createContext({ document: doc, Node: No, console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {}, innerWidth: 1900, addEventListener() {}, removeEventListener() {},
    location: { hash: '', search: '' }, localStorage: { getItem: k => guarda[k] ?? null, setItem(k, v) { guarda[k] = v; } },
    fetch: async (url, o = {}) => {
      const b = o.body ? JSON.parse(o.body) : null, c = d.mapa.canvas;
      if (o.method === 'PUT' && url.startsWith('/api/canvas/')) {
        gravados.push(b);
        for (const [id, p] of Object.entries(url.endsWith('/layout') ? b.pos : b)) if (p.reset) delete c.pos[id]; else c.pos[id] = { x: p.x, y: p.y };
        for (const n of b.notes || []) Object.assign(c.notes.find(x => x.id === n.id) || {}, n);
      }
      const r = url === '/api/servers' ? d.srv : url === '/api/netmap' ? d.mapa : {};
      return { ok: true, status: 200, json: async () => structuredClone(r) };
    } });
  for (const [nome, js] of FONTES) vm.runInContext(nome === 'canvas.js' ? js.replace(/^boot\(\);?\s*$/m, '') : js, ctx, { filename: nome });
  const js = s => vm.runInContext(s, ctx);
  js('showDashboard()');
  for (let i = 0; i < 50 && !js('!!map.world'); i++) await new Promise(r => setTimeout(r, 2));
  return { js, d, gravados, organizar: m => js(`organizar('${m}')`), refresh: () => js('refresh()') };
}

// ---------- medida do desenho ----------

const FONTE = { mname: 13, mip: 11, 'zone-name': 13, 'zone-kind': 11.2, cmore: 10 };
const junta = l => l.length ? { x0: Math.min(...l.map(r => r.x0)), y0: Math.min(...l.map(r => r.y0)), x1: Math.max(...l.map(r => r.x1)), y1: Math.max(...l.map(r => r.y1)) } : null;
const num = v => parseFloat(v || 0);
// Caixa do que está desenhado dentro de el, em coordenadas do mundo. O halo (só no foco) e as linhas finas do leque não contam.
function medir(el, ox = 0, oy = 0) {
  const a = el.attrs, t = /translate\(([-\d.e]+),([-\d.e]+)\)/.exec(a.transform || '');
  if (t) { ox += +t[1]; oy += +t[2]; }
  const cls = el.className;
  if (cls === 'halo' || ['title', 'line', 'path', 'defs'].includes(el.tagName)) return null;
  if (el.tagName === 'circle') { const r = num(a.r); return { x0: ox + num(a.cx) - r, x1: ox + num(a.cx) + r, y0: oy + num(a.cy) - r, y1: oy + num(a.cy) + r }; }
  if (el.tagName === 'rect') return { x0: ox + num(a.x), y0: oy + num(a.y), x1: ox + num(a.x) + num(a.width), y1: oy + num(a.y) + num(a.height) };
  if (el.tagName === 'polygon') { const p = a.points.split(' ').map(q => q.split(',').map(Number)); return junta(p.map(([x, y]) => ({ x0: ox + x, x1: ox + x, y0: oy + y, y1: oy + y }))); }
  if (el.tagName === 'text') {
    const px = FONTE[cls.split(' ')[0]]; if (!px) return null; // números dentro de selos: o rect já mede
    const w = larguraTexto(el.textContent, px), x = ox + num(a.x) - (cls.startsWith('zone') ? 0 : w / 2), y = oy + num(a.y);
    return { x0: x, x1: x + w, y0: y - px * 0.8, y1: y + px * 0.25 };
  }
  return junta(el.children.filter(c => c instanceof El).map(c => medir(c, ox, oy)).filter(Boolean));
}
const cruza = (a, b) => Math.max(0, Math.min(a.x1, b.x1) - Math.max(a.x0, b.x0)) * Math.max(0, Math.min(a.y1, b.y1) - Math.max(a.y0, b.y0));
function desenho(p) {
  const mundo = p.js('map.world'), grupos = new Map(p.js('[...model().nodes.values()].map(n => [n.id, n.group, n.name])').map(([id, g, n]) => [id, { g, n }]));
  const nos = mundo.querySelectorAll('.mnode').map(el => {
    const id = el.dataset.fk.slice(2);
    return { id, nome: grupos.get(id).n, rede: grupos.get(id).g, caixa: junta([medir(el), el.orbit && medir(el.orbit)].filter(Boolean)) };
  });
  const redes = p.js('model().groups.map(g => [g.id, g.name])');
  const zonas = mundo.querySelectorAll('.zone').map((el, i) => ({ el, caixa: medir(el.children[0]), titulo: junta([medir(el.children[1]), medir(el.children[2])]) }));
  return { nos, zonas, redes, quadros: p.js('notesOf().map(n => ({id: n.id, x0: n.x, y0: n.y, x1: n.x + n.w, y1: n.y + n.h}))') };
}
// Lista o que está errado no desenho. Vazia = cada um no seu lugar.
function defeitos(p) {
  const { nos, zonas } = desenho(p), ruins = [];
  nos.forEach((a, i) => nos.slice(i + 1).forEach(b => { const k = cruza(a.caixa, b.caixa); if (k > 0) ruins.push(`${a.nome} × ${b.nome}: ${Math.round(k)} px²`); }));
  zonas.forEach((z, i) => {
    // a rede de cada área é a dos membros que ela envolve: no modelo, as áreas saem na ordem das redes com membros à vista
    const comGente = p.js('model().groups.map(g => g.id)').filter(g => nos.some(n => n.rede === g)), rede = comGente[i];
    for (const n of nos) {
      if (n.rede !== rede) { const k = cruza(n.caixa, z.caixa); if (k > 0) ruins.push(`${n.nome} (de fora) na rede ${rede}: ${Math.round(k)} px²`); continue; }
      if (n.caixa.x0 < z.caixa.x0 + 8 || n.caixa.x1 > z.caixa.x1 - 8 || n.caixa.y1 > z.caixa.y1 - 8 || n.caixa.y0 < z.caixa.y0 + 8) ruins.push(`${n.nome} sem folga na própria rede ${rede}`);
      if (cruza(n.caixa, z.titulo) > 0) ruins.push(`${n.nome} cobre o título da rede ${rede}`);
    }
    if (z.titulo.x1 > z.caixa.x1) ruins.push(`título da rede ${rede} sai da caixa`);
    zonas.slice(i + 1).forEach(o => { if (cruza(z.caixa, o.caixa) > 0) ruins.push('duas redes se cruzam'); });
  });
  return ruins;
}
const limpo = (p, quando) => assert.deepEqual(defeitos(p), [], quando);
const posicoes = p => p.js('JSON.stringify(map.pos)');

// ponto de partida apertado: grade por nome de 190 × 132, a entrada do "Alinhar"
const gradeApertada = d => Object.fromEntries([...d.srv].sort((a, b) => a.name.localeCompare(b.name)).map((n, i) => [n.id, { x: (i % 5) * 190, y: Math.floor(i / 5) * 132 }]));
const MODOS = ['tipo', 'nome', 'alinhar'];
const CENARIOS = {
  '1 rede privada de um membro só': () => dados({ servidores: SERVIDORES, redes: UMA }),
  '2 redes com vários membros': () => dados({ servidores: SERVIDORES, redes: DUAS }),
  'sem rede': () => dados({ servidores: SERVIDORES }),
  'com ligações entre servidores': () => dados({ servidores: SERVIDORES, redes: DUAS, links: [['s0', 's1'], ['s1', 's3'], ['s5', 's7']] }),
};

for (const modo of MODOS) {
  for (const [nome, faz] of Object.entries(CENARIOS)) {
    test(`Organizar ${modo}: ${nome}`, async () => {
      const d = faz(); d.mapa.canvas.pos = gradeApertada(d);
      const p = await painel(d);
      assert.equal(desenho(p).nos.length, 12);
      await p.organizar(modo); limpo(p, 'depois de organizar');
      const uma = posicoes(p); await p.organizar(modo);
      assert.equal(posicoes(p), uma, 'organizar de novo não pode mexer em nada');
    });
  }

  test(`Organizar ${modo}: só alguns leques abertos`, async () => {
    const d = dados({ servidores: SERVIDORES, redes: DUAS }); d.mapa.canvas.pos = gradeApertada(d);
    const p = await painel(d, { abertos: ['s5', 's7'] });
    await p.organizar(modo); limpo(p);
  });

  test(`Organizar ${modo}: com o filtro de rede ligado, e ao tirar o filtro`, async () => {
    const d = dados({ servidores: SERVIDORES, redes: DUAS }); d.mapa.canvas.pos = gradeApertada(d);
    const p = await painel(d);
    p.js("map.net = 'net:192.168.50.0/24'; drawMap()");
    assert.equal(desenho(p).nos.length, 3);
    await p.organizar(modo); limpo(p, 'filtrado');
    p.js("map.net = '-'; drawMap()"); limpo(p, 'sem rede');
    p.js("map.net = ''; drawMap()"); limpo(p, 'todas');
  });

  test(`Organizar ${modo}: containers mudam de número depois`, async () => {
    const d = dados({ servidores: SERVIDORES, redes: DUAS }); d.mapa.canvas.pos = gradeApertada(d);
    const p = await painel(d);
    await p.organizar(modo);
    // quem não tinha container nenhum fica de fora: sem leque não há reserva, e o mapa só de nós simples segue compacto
    for (const fator of [n => n + 3, n => Math.max(0, n - 10), n => Math.round(n * 1.25)]) {
      const orig = structuredClone(d.srv);
      d.srv.filter(s => s.report.docker.containers.length).forEach(s => { const n = fator(s.report.docker.containers.length); s.report.docker.containers = Array.from({ length: n }, (_, k) => container(k)); });
      await p.refresh(); limpo(p, 'com outro número, sem organizar de novo');
      d.srv.splice(0, d.srv.length, ...orig);
    }
    // um salto grande (4 → 60) pede organizar de novo, e o resultado volta a caber
    d.srv[7].report.docker.containers = Array.from({ length: 60 }, (_, k) => container(k));
    await p.refresh(); await p.organizar(modo); limpo(p, 'depois do salto');
  });

  test(`Organizar ${modo}: dentro de quadros, cada nó fica no seu e a rede não mistura`, async () => {
    const d = dados({ servidores: SERVIDORES, redes: DUAS, quadros: [
      { id: 'note:a', title: 'Produção', text: 'linha 1', color: '#3fb950', x: -100, y: -100, w: 900, h: 420 }, { id: 'note:b', title: 'Teste', text: '', color: '#4cc2ff', x: 1000, y: -100, w: 400, h: 400 }] });
    d.mapa.canvas.pos = gradeApertada(d);
    // no quadro A: a rede 1 inteira e dois de fora; no B: a rede 2 inteira e um de fora; o resto, solto
    Object.assign(d.mapa.canvas.pos, { s0: { x: 0, y: 0 }, s1: { x: 190, y: 0 }, s7: { x: 380, y: 0 }, s8: { x: 0, y: 132 }, s2: { x: 1100, y: 0 }, s4: { x: 1200, y: 20 }, s3: { x: 1250, y: 10 }, s5: { x: 1300, y: 100 },
      s6: { x: 0, y: 600 }, s9: { x: 190, y: 600 }, s10: { x: 380, y: 600 }, s11: { x: 570, y: 600 } });
    const p = await painel(d);
    await p.organizar(modo); limpo(p);
    const { nos, quadros } = desenho(p), no = Object.fromEntries(nos.map(n => [n.id, n.caixa]));
    const dentro = (c, q) => c.x0 >= q.x0 && c.x1 <= q.x1 && c.y0 >= q.y0 && c.y1 <= q.y1;
    for (const [q, ids] of [[0, ['s0', 's1', 's7', 's8']], [1, ['s2', 's3', 's4', 's5']]]) for (const id of ids) assert.ok(dentro(no[id], quadros[q]), id + ' saiu do quadro');
    for (const id of ['s6', 's9', 's10', 's11']) for (const q of quadros) assert.equal(cruza(no[id], q), 0, id + ' invadiu um quadro');
    assert.equal(cruza(quadros[0], quadros[1]), 0);
    const uma = posicoes(p); await p.organizar(modo); assert.equal(posicoes(p), uma, 'segunda vez não mexe');
  });

  test(`Organizar ${modo}: Desfazer volta às posições de antes`, async () => {
    const d = dados({ servidores: SERVIDORES, redes: UMA });
    d.mapa.canvas.pos = Object.fromEntries([...d.srv].map((n, i) => [n.id, { x: (i * 337) % 1500, y: (i * 211) % 900 }]));
    const p = await painel(d), antes = JSON.parse(posicoes(p));
    await p.organizar(modo); assert.notDeepEqual(JSON.parse(posicoes(p)), antes);
    await p.js('undoOrganize()'); assert.deepEqual(JSON.parse(posicoes(p)), antes);
  });
}

test('Por tipo: abrir um leque fechado depois abre espaço para ele', async () => {
  const d = dados({ servidores: SERVIDORES, redes: DUAS });
  const p = await painel(d, { abertos: [] });
  await p.organizar('tipo'); limpo(p, 'tudo fechado');
  p.js("map.ctrOpen.add('s5'); map.ctrOpen.add('s0'); drawMap()"); limpo(p, 'dois abertos');
});

test('servidor e membro de rede que aparecem depois de organizar entram sem cobrir ninguém', async () => {
  const d = dados({ servidores: SERVIDORES, redes: DUAS }); const p = await painel(d);
  await p.organizar('nome');
  const novo = dados({ servidores: { ...SERVIDORES, 'novo-solto': 30, 'novo-na-rede': 30 }, redes: { ...DUAS, '10.8.0.0/24': [...DUAS['10.8.0.0/24'], 'novo-na-rede'] } });
  d.srv.push(...novo.srv.slice(12)); d.mapa.nodes = novo.mapa.nodes;
  p.js("map.ctrOpen.add('s12'); map.ctrOpen.add('s13')");
  await p.refresh(); assert.equal(desenho(p).nos.length, 14); limpo(p);
});

test('mapa só com nós simples continua na grade de 190 × 132', async () => {
  const d = dados({ servidores: Object.fromEntries('abcdefgh'.split('').map(c => [c, 0])) });
  const p = await painel(d);
  await p.organizar('nome');
  const pos = JSON.parse(posicoes(p));
  const xs = [...new Set(Object.values(pos).map(q => q.x))].sort((a, b) => a - b), ys = [...new Set(Object.values(pos).map(q => q.y))].sort((a, b) => a - b);
  assert.deepEqual(xs.map(x => x - xs[0]), [0, 190, 380, 570]); assert.deepEqual(ys.map(y => y - ys[0]), [0, 132]);
});
