'use strict';
// Every string that comes from a sample or a model is inserted with
// textContent / createTextNode, never innerHTML.
const $ = (id) => document.getElementById(id);
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v; else if (k === 'style') e.style.cssText = v; else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
// replaceChildren that accepts nested arrays of nodes/strings
const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null));
const mole = $('mole'), bubble = $('bubble');
function mood(state, text) {
  mole.setAttribute('class', 'mole ' + state);
  if (text) bubble.textContent = text;
}
async function api(path, body) {
  const r = await fetch(path, body === undefined ? { credentials: 'same-origin' } : {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-REA': '1' }, body: JSON.stringify(body),
  });
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).error || msg; } catch (_) {}
    throw new Error(msg);
  }
  return r;
}
const fmtSize = (n) => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
const hex = (n) => '0x' + Number(n).toString(16);

let current = null, report = null, sessionId = null;

// ---------- abas
document.querySelectorAll('#tabs button').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('#tabs button').forEach((x) => x.classList.toggle('on', x === b));
  document.querySelectorAll('.pane').forEach((p) => p.classList.toggle('on', p.id === b.dataset.tab));
}));

// ---------- lista de amostras e upload
async function loadSamples() {
  const ul = $('samples');
  ul.replaceChildren();
  try {
    const list = await (await api('/api/samples')).json();
    if (!list.length) ul.append(h('li', { class: 'mut' }, 'Nenhuma amostra ainda.'));
    for (const f of list) {
      const li = h('li', { title: f.path }, h('span', {}, f.name), h('small', {}, fmtSize(f.size)));
      li.addEventListener('click', () => select(f, li));
      ul.append(li);
    }
  } catch (e) { mood('alert', 'Não consegui listar: ' + e.message); }
}
$('refresh').addEventListener('click', loadSamples);
const drop = $('drop'), fileInput = $('file');
drop.addEventListener('click', () => fileInput.click());
drop.addEventListener('keydown', (e) => { if (e.key === 'Enter') fileInput.click(); });
['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', (e) => { if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); });
fileInput.addEventListener('change', () => { if (fileInput.files[0]) upload(fileInput.files[0]); });
async function upload(file) {
  mood('working', 'Guardando uma cópia da amostra…');
  const fd = new FormData();
  fd.append('file', file);
  try {
    const r = await fetch('/api/upload', { method: 'POST', credentials: 'same-origin', headers: { 'X-REA': '1' }, body: fd });
    if (!r.ok) throw new Error((await r.json()).error);
    const f = await r.json();
    await loadSamples();
loadNotices(true);
setInterval(() => loadNotices(false), 60000);
    await select({ path: f.path, name: f.name, size: file.size });
  } catch (e) { mood('alert', 'Falha no envio: ' + e.message); }
}

// ---------- análise
async function select(f, li) {
  document.querySelectorAll('#samples li').forEach((x) => x.classList.toggle('on', x === li));
  current = f; report = null; sessionId = null;
  $('log').replaceChildren();
  $('sel').textContent = f.path;
  $('exportMd').disabled = $('runGhidra').disabled = true;
  mood('working', 'Escavando ' + f.name + '…');
  try {
    report = await (await api('/api/analyze', { path: f.path, format: 'json' })).json();
  } catch (e) { mood('alert', 'Erro: ' + e.message); return; }
  render(report);
  $('exportMd').disabled = false;
  $('runGhidra').disabled = !(report.binary);
  const bad = (report.findings || []).filter((x) => x.severity !== 'info').length;
  if (!report.integrity_verified) mood('alert', 'Atenção: o hash mudou durante a análise!');
  else if (bad) mood('alert', bad + ' ponto(s) de atenção encontrado(s).');
  else mood('happy', 'Pronto! Nada de preocupante à primeira vista.');
}

function kv(rows) {
  const t = h('table');
  for (const [k, v] of rows) t.append(h('tr', {}, h('th', {}, k), h('td', {}, v)));
  return t;
}
function table(head, rows) {
  const t = h('table', {}, h('tr', {}, head.map((x) => h('th', {}, x))));
  for (const r of rows) t.append(h('tr', {}, r.map((c) => h('td', {}, c))));
  return t;
}
function render(r) {
  const ent = Math.min(100, (r.entropy / 8) * 100);
  put($('resumo'),
    h('div', { class: 'cards' },
      h('div', { class: 'card' }, h('h3', {}, 'Arquivo'), kv([['Nome', r.file.name], ['Tamanho', fmtSize(r.file.size)], ['Tipo', r.type.name], ['Categoria', r.type.kind]])),
      h('div', { class: 'card' }, h('h3', {}, 'Hashes'), kv([['MD5', h('code', {}, r.hashes.md5)], ['SHA-1', h('code', {}, r.hashes.sha1)], ['SHA-256', h('code', {}, r.hashes.sha256)]])),
      h('div', { class: 'card' }, h('h3', {}, 'Entropia ' + r.entropy.toFixed(2) + ' / 8'), h('div', { class: 'bar' }, h('i', { style: 'width:' + ent + '%' })),
        h('p', { class: 'mut' }, r.entropy > 7.5 ? 'Muito alta: possível pacote/criptografia.' : r.entropy < 1 ? 'Muito baixa: preenchimento.' : 'Faixa normal.')),
      h('div', { class: 'card' }, h('h3', {}, 'Integridade'), kv([['Somente leitura', String(r.read_only)], ['Hash reverificado', String(r.integrity_verified)]]))),
    h('h2', {}, 'Achados'),
    (r.findings || []).length ? (r.findings || []).map((f) => h('div', { class: 'f ' + f.severity }, h('b', {}, f.severity + ': '), f.message)) : h('p', { class: 'mut' }, 'Nenhum achado.'));

  const d = [];
  if (r.binary) {
    const b = r.binary;
    d.push(h('h2', {}, 'Binário ' + b.format), kv([['Arquitetura', b.arch + ' ' + b.bits + '-bit'], ['Tipo', b.kind], ['Entry point', hex(b.entry)], ['Símbolos', b.symbols + (b.stripped ? ' (stripped)' : '')], ['Bibliotecas', (b.libraries || []).join(', ')], ['Imports', String((b.imports || []).length)]]),
      table(['Seção', 'Endereço', 'Tamanho', 'Flags'], (b.sections || []).map((s) => [s.name, hex(s.addr), String(s.size), s.flags])));
  }
  if (r.archive) {
    const a = r.archive;
    d.push(h('h2', {}, 'Contêiner ' + a.flavor), kv([['Entradas', String(a.entry_count)], ['Descompactado', fmtSize(a.total_uncompressed)]]));
    if (a.apk) d.push(h('h2', {}, 'APK'), kv([['Pacote', a.apk.package || '?'], ['DEX', (a.apk.dex_files || []).join(', ')], ['ABIs', (a.apk.native_abis || []).join(', ')], ['Assinaturas', (a.apk.signatures || []).join(', ')]]),
      h('h2', {}, 'Permissões'), (a.apk.permissions || []).map((p) => h('div', {}, h('code', {}, p))));
    d.push(table(['Entrada', 'Tamanho', 'Método', 'SHA-256'], (a.entries || []).map((e) => [e.name, String(e.size), e.method, e.sha256 || ''])));
  }
  if (r.firmware) {
    const f = r.firmware;
    if (f.iso) d.push(h('h2', {}, 'ISO 9660'), kv([['Volume', f.iso.volume_id], ['Sistema', f.iso.system_id], ['Criada', f.iso.created || '?'], ['Boot', (f.iso.el_torito || []).map((e) => e.platform).join(', ') || 'nenhum']]));
    if ((f.partitions || []).length) d.push(h('h2', {}, 'Partições'), table(['Esquema', '#', 'Tipo', 'Nome', 'LBA', 'Setores'], f.partitions.map((p) => [p.scheme, String(p.index), p.type, p.name || '', String(p.start_lba), String(p.sectors)])));
    if ((f.high_entropy_regions || []).length) d.push(h('h2', {}, 'Alta entropia'), table(['Início', 'Fim', 'Entropia'], f.high_entropy_regions.map((g) => [hex(g.start), hex(g.end), g.entropy.toFixed(2)])));
    d.push(h('h2', {}, 'Assinaturas'), table(['Offset', 'Nome'], (f.signatures || []).map((s) => [hex(s.offset), s.name])));
  }
  put($('detalhes'), d.length ? d : h('p', { class: 'mut' }, 'Sem estrutura adicional para este tipo.'));
  put($('strings'),h('p', { class: 'mut' }, (r.strings_total || 0) + ' strings; mostrando ' + (r.strings || []).length),
    h('div', { class: 'strs mono' }, (r.strings || []).join('\n')));
}

$('exportMd').addEventListener('click', async () => {
  if (!current) return;
  const fmt = $('exportFmt').value;
  const r = await api('/api/analyze', { path: current.path, format: fmt });
  const url = URL.createObjectURL(await r.blob());
  const a = h('a', { href: url, download: 'relatorio-' + current.name + '.' + fmt });
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
});
$('runGhidra').addEventListener('click', async () => {
  if (!current || !confirm('Rodar o Ghidra pode levar vários minutos. Continuar?')) return;
  mood('working', 'Ghidra desmontando o binário…');
  try {
    const g = await (await api('/api/ghidra', { path: current.path })).json();
    $('detalhes').append(h('h2', {}, 'Ghidra: ' + g.function_count + ' funções'),
      table(['Função', 'Endereço', 'Tamanho'], (g.functions || []).slice(0, 300).map((f) => [f.name, f.entry, String(f.size)])));
    mood('happy', 'Ghidra terminou! Veja na aba Detalhes.');
  } catch (e) { mood('alert', 'Ghidra: ' + e.message); }
});

// ---------- chat
function addMsg(cls, text) { const m = h('div', { class: 'msg ' + cls }, text); $('log').append(m); $('log').scrollTop = 1e9; return m; }
$('chatForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = $('chatText').value.trim();
  if (!current) { mood('alert', 'Escolha uma amostra primeiro.'); return; }
  $('chatText').value = '';
  if (!sessionId) sessionId = crypto.randomUUID();
  if (text) addMsg('u', text);
  const out = addMsg('a', '');
  mood('working', 'Pensando…');
  try {
    const r = await fetch('/api/chat', {
      method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-REA': '1' },
      body: JSON.stringify({ session: sessionId, path: current.path, text, allow_ghidra: $('allowGhidra').checked }),
    });
    if (!r.ok) throw new Error((await r.json()).error);
    const rd = r.body.getReader(), dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await rd.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line) continue;
        const ev = JSON.parse(line);
        if (ev.type === 'delta') { out.textContent += ev.text; $('log').scrollTop = 1e9; }
        else if (ev.type === 'tool') addMsg('t', 'ferramenta: ' + ev.name);
        else if (ev.type === 'notice') addMsg('t', ev.text);
        else if (ev.type === 'error') throw new Error(ev.text);
      }
    }
    mood('happy', 'Respondi! Quer saber mais?');
  } catch (err) { out.textContent += '\n[erro] ' + err.message; mood('alert', 'O chat falhou.'); sessionId = null; }
});

// ---------- investigação de links
function showUrl(res) {
  const info = res.url, fs = res.findings || [];
  const rows = [['URL (inofensiva)', h('code', {}, info.defanged || '')], ['Host', info.host]];
  const out = [h('div', { class: 'card' }, kv(rows))];
  if (res.chain) {
    out.push(h('h2', {}, 'Redirecionamentos'), table(['URL', 'HTTP', 'Destino'], res.chain.map((x) => [x.url, String(x.status), x.location || ''])));
    out.push(kv([['Final', res.final_url], ['Tipo declarado', res.content_type], ['Nome sugerido', res.suggested_filename || ''], ['Quarentena', res.quarantine_file || ''], ['SHA-256', h('code', {}, res.sha256 || '')]]));
    if (res.tls) out.push(h('h2', {}, 'TLS'), kv([['Assunto', res.tls.subject], ['Emissor', res.tls.issuer], ['Dias restantes', String(res.tls.days_left)], ['Versão', res.tls.tls_version]]));
    if (res.html) out.push(h('h2', {}, 'Página (estático)'), kv([['Título', res.html.title || ''], ['Formulários', res.html.forms + ' (' + res.html.password_forms + ' com senha)'], ['Scripts', String(res.html.scripts)], ['Iframes', String(res.html.iframes)]]));
  }
  out.push(h('h2', {}, 'Achados'), fs.length ? fs.map((f) => h('div', { class: 'f ' + f.severity }, h('b', {}, f.severity + ': '), f.message)) : h('p', { class: 'mut' }, 'Nenhum achado.'));
  if (res.quarantine_file) {
    const b = h('button', { class: 'ghost' }, 'Analisar o arquivo baixado');
    b.addEventListener('click', async () => { await loadSamples(); select({ path: res.quarantine_file, name: res.quarantine_file.split('/').pop(), size: res.size }); });
    out.push(b);
  }
  put($('urlOut'), out);
  const bad = fs.filter((f) => f.severity === 'high').length;
  mood(bad ? 'alert' : 'happy', bad ? bad + ' achado(s) grave(s) neste link.' : 'Link verificado.');
}
async function runUrl(fetchIt) {
  const url = $('urlText').value.trim();
  if (!url) return;
  if (fetchIt && !confirm('Baixar este link para a quarentena? Isso acessa a internet.')) return;
  mood('working', fetchIt ? 'Baixando com cuidado…' : 'Examinando o endereço…');
  try { showUrl(await (await api('/api/url', { url, fetch: fetchIt })).json()); }
  catch (e) { put($('urlOut'), h('div', { class: 'f high' }, e.message)); mood('alert', 'Não deu: ' + e.message); }
}
$('urlForm').addEventListener('submit', (e) => { e.preventDefault(); runUrl(false); });
$('urlFetch').addEventListener('click', () => runUrl(true));

// ---------- avisos (notificações do sistema)
const DISMISS_KEY = 'rea.dismissed';
const dismissed = () => { try { return new Set(JSON.parse(localStorage.getItem(DISMISS_KEY) || '[]')); } catch (_) { return new Set(); } };
let allNotices = [];
function renderNotices(showAll) {
  const gone = dismissed();
  const shown = allNotices.filter((n) => showAll || !gone.has(n.id));
  const bellN = $('bellN');
  const open = allNotices.filter((n) => !gone.has(n.id)).length;
  bellN.textContent = String(open);
  bellN.classList.toggle('zero', open === 0);
  put($('noticeList'), shown.length ? shown.map((n) => {
    const x = h('button', { class: 'x', title: 'Dispensar' }, 'Dispensar');
    x.addEventListener('click', () => { const d = dismissed(); d.add(n.id); localStorage.setItem(DISMISS_KEY, JSON.stringify([...d])); renderNotices(showAll); });
    return h('div', { class: 'notice ' + n.severity }, x, h('h3', {}, n.title), h('p', {}, n.body),
      (n.commands || []).map((c) => h('pre', {}, h('code', {}, c))));
  }) : h('p', { class: 'mut' }, 'Tudo em ordem.'));
}
async function loadNotices(announce) {
  try {
    allNotices = await (await api('/api/notices')).json();
    renderNotices(false);
    const open = allNotices.filter((n) => !dismissed().has(n.id)).length;
    if (announce && open) { $('noticePanel').hidden = false; $('bell').setAttribute('aria-expanded', 'true'); mood('alert', 'Você tem ' + open + ' aviso(s). Dê uma olhada!'); }
  } catch (_) { /* avisos são opcionais */ }
}
$('bell').addEventListener('click', () => { const p = $('noticePanel'); p.hidden = !p.hidden; $('bell').setAttribute('aria-expanded', String(!p.hidden)); });
$('restore').addEventListener('click', () => { localStorage.removeItem(DISMISS_KEY); renderNotices(false); });
// ---------- IA disponível
(async () => {
  try {
    const l = await (await api('/api/llm')).json();
    $('llmBadge').textContent = l.length ? 'IA: ' + l.map((x) => x.kind).join(', ') : 'IA: nenhuma local';
  } catch (_) { $('llmBadge').textContent = 'IA: indisponível'; }
})();
loadSamples();
loadNotices(true);
setInterval(() => loadNotices(false), 60000);
