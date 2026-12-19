'use strict';
// Hospedagens compartilhadas (Hostinger, HostGator, cPanel): nós próprios no mapa, com a lista
// de sites WordPress, o que está desatualizado e a atualização com cópia e volta automática.
// Depende de app.js e canvas.js.

const sitePend = s => (s.core_new ? 1 : 0) + (s.plugins || []).length + (s.themes || []).length;
const siteName = s => (s.url || s.path).replace(/^https?:\/\//, '').replace(/\/$/, '');
const SITE_RESULT = { ok: ['ok', 'Atualizado'], voltou: ['warn', 'Voltou à versão anterior'], recusado: ['warn', 'Não mexi'], erro: ['bad', 'Deu errado'] };

function hostingSide(x) {
  const scan = h('button', { class: 'btn', type: 'button', disabled: x.scanning, onclick: async () => {
    scan.disabled = true;
    try { await api('POST', '/api/hostings/' + x.id + '/scan'); toast('Medindo os sites de ' + x.name + '. Leva alguns minutos.'); setTimeout(refresh, 800); }
    catch (e) { toast(e.message, true); scan.disabled = false; }
  } }, x.scanning ? 'Medindo…' : 'Medir agora');
  const fine = x.total - x.pending - x.unread;
  return h('div', null,
    h('div', { class: 'side-sec' }, h('table', null, h('tbody', null,
      h('tr', null, h('th', null, 'Conta'), h('td', { class: 'mono' }, x.user + '@', ip(x.host), ':' + x.port)),
      h('tr', null, h('th', null, 'Sites'), h('td', null, x.total || '—')),
      h('tr', null, h('th', null, 'Com atualização'), h('td', null, h('b', { class: x.pending ? 'warn' : '' }, x.pending))),
      h('tr', null, h('th', null, 'Em dia'), h('td', null, fine)),
      x.unread ? h('tr', null, h('th', null, 'Não consegui medir'), h('td', null, h('b', { class: 'bad' }, x.unread))) : null,
      h('tr', null, h('th', null, 'Última medição'), h('td', null, x.scanned_at ? timeEl(x.scanned_at) : x.scanning ? 'em andamento' : 'nunca')),
      x.notes ? h('tr', null, h('th', null, 'Notas'), h('td', null, x.notes)) : null))),
    x.scan_err ? h('div', { class: 'side-sec' }, h('div', { class: 'error' }, 'A última medição falhou: ' + x.scan_err)) : null,
    h('div', { class: 'side-actions' },
      h('button', { class: 'btn primary', type: 'button', 'data-fk': 'sites:' + x.id, disabled: !x.total, onclick: () => sitesModal(x) }, 'Ver sites'), scan,
      h('button', { class: 'btn danger', type: 'button', onclick: async () => {
        if (!confirm('Tirar "' + x.name + '" do painel? Os sites não são alterados.')) return;
        try { await api('DELETE', '/api/hostings/' + x.id); map.selected = null; refresh(); } catch (e) { toast(e.message, true); }
      } }, 'Remover')));
}

function askSiteCode() {
  return new Promise(resolve => {
    const inp = h('input', { type: 'text', inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', style: 'width:140px' });
    let done = false;
    const finish = v => { if (!done) { done = true; resolve(v); close(); } };
    const form = h('form', { onsubmit: e => { e.preventDefault(); finish(inp.value.trim()); } },
      h('p', { class: 'muted' }, 'Digite o código de 6 dígitos do app autenticador.'), h('label', { class: 'field' }, h('span', null, 'Código do 2FA'), inp),
      h('button', { class: 'btn primary' }, 'Confirmar'));
    const close = modal('Confirme com o 2FA', form, { onClose: () => { if (!done) { done = true; resolve(null); } } });
  });
}

function sitesModal(x) {
  const base = '/api/hostings/' + x.id;
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Carregando os sites…'));
  let stop = false;
  const close = modal('Sites — ' + x.name, box, { cls: 'wide', onClose: () => { stop = true; restoreFocus('sites:' + x.id); } });
  const picked = new Set();
  let only = true, q = '';

  const list = async () => {
    let d;
    try { d = await api('GET', base); } catch (e) { fill(box, h('div', { class: 'error' }, e.message)); return; }
    if (stop) return;
    const body = h('tbody'), info = h('b'), err = h('div', { role: 'alert' });
    const go = h('button', { class: 'btn primary', type: 'button', onclick: () => apply([...picked]) }, 'Atualizar marcados');
    const count = () => { info.textContent = picked.size + (picked.size === 1 ? ' site marcado' : ' sites marcados'); go.disabled = !picked.size; };
    const detail = s => h('div', { class: 'site-det' },
      s.core_new ? h('div', null, h('b', null, 'WordPress '), h('span', { class: 'mono' }, s.core + ' → ' + s.core_new)) : null,
      [['Plugins', s.plugins], ['Temas', s.themes]].map(([t, l]) => l && l.length ? h('div', null, h('b', null, t + ' '), l.map(u => h('span', { class: 'chip mono' }, u.name + ' ' + u.from + ' → ' + u.to))) : null));
    const row = s => {
      const n = sitePend(s);
      const cb = h('input', { type: 'checkbox', checked: picked.has(s.path), disabled: !n || !!s.err, 'aria-label': 'Marcar ' + siteName(s),
        onchange: e => { e.target.checked ? picked.add(s.path) : picked.delete(s.path); count(); } });
      const what = s.err ? h('span', { class: 'bad' }, 'Não medi: ' + s.err) : !n ? h('span', { class: 'ok' }, 'Em dia')
        : h('details', null, h('summary', null, [s.core_new ? 'WordPress ' + s.core + ' → ' + s.core_new : null, (s.plugins || []).length ? s.plugins.length + ' plugins' : null, (s.themes || []).length ? s.themes.length + ' temas' : null].filter(Boolean).join(' · ')), detail(s));
      return h('tr', null, h('td', null, cb),
        h('td', null, s.url ? h('a', { href: s.url, target: '_blank', rel: 'noopener noreferrer' }, siteName(s)) : h('span', { class: 'mono' }, s.path),
          s.http && s.http[0] !== '2' ? h('small', { class: 'bad' }, ' responde ' + s.http) : null),
        h('td', { class: 'mono muted' }, s.php || '?'), h('td', null, what),
        h('td', null, n && !s.err ? h('button', { class: 'btn small', type: 'button', onclick: () => apply([s.path]) }, 'Atualizar') : null));
    };
    const draw = () => {
      const l = d.sites.filter(s => (!only || sitePend(s) || s.err) && (!q || siteName(s).toLowerCase().includes(q)))
        .sort((a, b) => !!a.err - !!b.err || siteName(a).localeCompare(siteName(b)));
      fill(body, l.length ? l.map(row) : h('tr', null, h('td', { colspan: 5, class: 'muted' }, 'Nenhum site aqui.')));
      count();
    };
    const apply = async paths => {
      fill(err);
      const names = paths.map(p => siteName(d.sites.find(s => s.path === p)));
      const pw = await askPassword(names.length === 1 ? 'Atualizar ' + names[0] : 'Atualizar ' + names.length + ' sites',
        'Um site por vez: copia o banco e o código, atualiza plugins, temas e WordPress e confere a página inicial e o login. Se quebrar, volta sozinho e para ali. Formulários, carrinho e pagamento não são testados. Confirme a senha do painel.');
      if (pw == null) return;
      const totp = await askSiteCode();
      if (totp == null) return;
      try { await api('POST', base + '/update', { password: pw, totp, sites: paths }); picked.clear(); follow(); }
      catch (e) { fill(err, h('div', { class: 'error' }, e.message)); }
    };
    fill(box,
      h('div', { class: 'site-bar' },
        h('input', { type: 'search', placeholder: 'Buscar site…', 'aria-label': 'Buscar site', value: q, oninput: e => { q = e.target.value.toLowerCase(); draw(); } }),
        h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: only, onchange: e => { only = e.target.checked; draw(); } }), h('span', null, 'Só os que precisam de atenção')),
        h('button', { class: 'linkbtn', type: 'button', onclick: follow }, 'ver última atualização')),
      h('div', { style: 'max-height:52vh;overflow:auto' }, h('table', { class: 'sites' },
        h('thead', null, h('tr', null, h('th', null, h('span', { class: 'sr' }, 'Marcar')), h('th', null, 'Site'), h('th', null, 'PHP'), h('th', null, 'Pendente'), h('th', null, h('span', { class: 'sr' }, 'Ação')))), body)),
      err, h('div', { class: 'side-actions', style: 'padding:10px 0 0;align-items:center' }, info, go));
    draw();
  };

  const follow = () => {
    const st = h('div', { role: 'status' }, 'Consultando…'), rows = h('tbody'), log = h('pre', { class: 'diff', style: 'max-height:260px;overflow:auto' });
    const back = h('button', { class: 'btn', type: 'button', onclick: () => { mine = false; list(); } }, '‹ Voltar aos sites');
    let mine = true, fails = 0;
    fill(box, st, h('table', { class: 'sites' }, rows), h('details', null, h('summary', null, 'Registro completo'), log), h('div', { class: 'side-actions', style: 'padding:10px 0 0' }, back));
    const tick = async () => {
      if (stop || !mine || !box.isConnected) return;
      try {
        const r = await api('GET', base + '/status');
        if (stop || !mine) return;
        fails = 0; log.textContent = r.log || '—';
        fill(rows, r.sites.map(s => { const [c, t] = SITE_RESULT[s.result] || ['muted', s.step || '']; return h('tr', null, h('td', { class: 'mono' }, s.path.replace(/^\/home\/[^/]+\//, '')), h('td', null, h('b', { class: c }, t + (s.result || r.interrupted ? '' : '…'))), h('td', null, s.msg || '')); }));
        fill(st, r.running ? h('p', null, 'Atualizando… pode fechar esta janela: continua na hospedagem.')
          : r.interrupted ? h('div', { class: 'error' }, 'A atualização parou no meio, sem terminar. Confira o último site da lista; a cópia está em ~/sentinela-backups, na hospedagem.')
            : h('p', null, r.sites.length ? 'Terminou.' : 'Nenhuma atualização feita pelo painel nesta conta.'));
        if (!r.running) { refresh(); return; }
      } catch (e) {
        if (e.status === 401) return;
        if (++fails >= 5) { fill(st, h('div', { class: 'error' }, 'Sem resposta da hospedagem: ' + e.message + ' (a atualização continua lá).')); return; }
      }
      setTimeout(tick, 5000);
    };
    tick();
  };
  list();
}

function hostingForm() {
  const f = {
    name: h('input', { type: 'text', placeholder: 'ex.: Hostinger clientes', required: true }),
    provider: h('select', null, Object.entries(HOST_LABEL).map(([v, t]) => h('option', { value: v }, t))),
    host: h('input', { type: 'text', required: true, placeholder: 'IP ou endereço do SSH' }),
    port: h('input', { type: 'number', value: 65002, min: 1, max: 65535 }),
    user: h('input', { type: 'text', required: true, autocomplete: 'off', placeholder: 'u123456789' }),
    auth: h('select', null, h('option', { value: 'panel_key' }, 'Chave do painel'), h('option', { value: 'key' }, 'Chave privada'), h('option', { value: 'password' }, 'Senha')),
    secret: h('textarea', { spellcheck: 'false', autocomplete: 'off' }), password: h('input', { type: 'password', autocomplete: 'new-password' }), notes: h('input', { type: 'text' }),
  };
  f.provider.addEventListener('change', () => { f.port.value = f.provider.value === 'hostinger' ? 65002 : f.provider.value === 'hostgator' ? 2222 : 22; });
  const sec = h('div');
  const drawSec = () => fill(sec, f.auth.value === 'panel_key' ? h('div', { class: 'note' }, 'Antes, adicione a chave pública do painel (em Configurações) às chaves SSH da conta, no painel da hospedagem.')
    : f.auth.value === 'key' ? h('label', { class: 'field' }, h('span', null, 'Chave privada'), f.secret) : h('label', { class: 'field' }, h('span', null, 'Senha do SSH'), f.password));
  f.auth.addEventListener('change', drawSec); drawSec();
  const err = h('div', { class: 'error', hidden: true }), save = h('button', { class: 'btn primary' }, 'Validar acesso e salvar');
  const field = (t, el) => h('label', { class: 'field' }, h('span', null, t), el);
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true; save.disabled = true; save.textContent = 'Conectando…';
    try {
      const r = await api('POST', '/api/hostings', { name: f.name.value, provider: f.provider.value, host: f.host.value, port: +f.port.value, user: f.user.value, auth_type: f.auth.value,
        private_key: f.auth.value === 'key' ? f.secret.value : '', password: f.auth.value === 'password' ? f.password.value : '', notes: f.notes.value });
      close(); toast('Hospedagem salva. Medindo os sites…');
      await api('POST', '/api/hostings/' + r.hosting.id + '/scan'); refresh();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    save.disabled = false; save.textContent = 'Validar acesso e salvar';
  } },
    h('div', { class: 'row' }, field('Nome', f.name), field('Provedor', f.provider)),
    h('div', { class: 'row' }, field('Endereço do SSH', f.host), field('Porta', f.port), field('Usuário', f.user)),
    field('Autenticação', f.auth), sec, field('Observações', f.notes), err, save);
  const close = modal('Nova hospedagem', form);
}
