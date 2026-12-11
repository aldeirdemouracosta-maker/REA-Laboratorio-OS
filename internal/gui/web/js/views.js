// Presentation only: pure functions that turn data into DOM nodes. No event
// listeners and no network here; interactive elements carry data-* attributes
// that the action map (map.js) binds to behaviour.
import { h, put, fmtSize, hex } from './dom.js';

export function kv(rows) {
  const t = h('table');
  for (const [k, v] of rows) t.append(h('tr', {}, h('th', { scope: 'row' }, k), h('td', {}, v)));
  return t;
}
export function table(head, rows) {
  const t = h('table', {}, h('tr', {}, head.map((x) => h('th', { scope: 'col' }, x))));
  for (const r of rows) t.append(h('tr', {}, r.map((c) => h('td', {}, c))));
  return t;
}
const card = (title, ...kids) => h('div', { class: 'card' }, h('h3', { class: 'card__title' }, title), ...kids);
const sev = (s) => ['medium', 'high', 'info'].includes(s) ? s : 'info';
export const findingList = (list) => (list || []).length
  ? list.map((f) => h('div', { class: 'finding finding--' + sev(f.severity) }, h('b', {}, f.severity + ': '), f.message))
  : h('p', { class: 'mut' }, t('Nenhum achado.'));

export function renderSamples(ul, list, currentPath) {
  put(ul, list.length ? list.map((f) => h('li', {}, h('button', {
    type: 'button', class: 'sample', title: f.path, 'data-path': f.path, 'data-name': f.name, 'data-size': String(f.size),
    'aria-current': String(f.path === currentPath),
  }, h('span', {}, f.name), h('small', {}, fmtSize(f.size))))) : h('li', { class: 'mut' }, t('Nenhuma amostra ainda.')));
}

export function renderSummary(el, r) {
  const ent = Math.min(100, (r.entropy / 8) * 100);
  const meter = h('div', { class: 'meter', role: 'img', 'aria-label': t('Entropia {0} / 8', r.entropy.toFixed(2)) }, h('i', { class: 'meter__fill' }));
  meter.firstChild.style.setProperty('--value', ent + '%');
  put(el,
    r.integrity_verified ? null : h('div', { class: 'callout callout--danger', role: 'alert' }, t('Atenção: o hash mudou durante a análise!')),
    h('div', { class: 'cards' },
      card(t('Arquivo'), kv([[t('Nome'), r.file.name], [t('Tamanho'), fmtSize(r.file.size)], [t('Tipo'), r.type.name], [t('Categoria'), r.type.kind]])),
      card('Hashes', kv([['MD5', h('code', {}, r.hashes.md5)], ['SHA-1', h('code', {}, r.hashes.sha1)], ['SHA-256', h('code', {}, r.hashes.sha256)]])),
      card(t('Entropia {0} / 8', r.entropy.toFixed(2)), meter,
        h('p', { class: 'mut' }, r.entropy > 7.5 ? t('Muito alta: possível pacote/criptografia.') : r.entropy < 1 ? t('Muito baixa: preenchimento.') : t('Faixa normal.'))),
      card(t('Integridade'), kv([[t('Somente leitura'), String(r.read_only)], [t('Hash reverificado'), String(r.integrity_verified)]]))),
    h('h2', {}, t('Achados')), findingList(r.findings));
}

export function renderDetails(el, r) {
  const d = [];
  if (r.binary) {
    const b = r.binary;
    d.push(h('h2', {}, t('Binário {0}', b.format)), kv([[t('Arquitetura'), b.arch + ' ' + b.bits + '-bit'], [t('Tipo'), b.kind], ['Entry point', hex(b.entry)], [t('Símbolos'), b.symbols + (b.stripped ? ' (stripped)' : '')], [t('Bibliotecas'), (b.libraries || []).join(', ')], ['Imports', String((b.imports || []).length)]]),
      table([t('Seção'), t('Endereço'), t('Tamanho'), 'Flags'], (b.sections || []).map((s) => [s.name, hex(s.addr), String(s.size), s.flags])));
  }
  if (r.archive) {
    const a = r.archive;
    d.push(h('h2', {}, t('Contêiner {0}', a.flavor)), kv([[t('Entradas'), String(a.entry_count)], [t('Descompactado'), fmtSize(a.total_uncompressed)]]));
    if (a.apk) d.push(h('h2', {}, 'APK'), kv([[t('Pacote'), a.apk.package || '?'], ['DEX', (a.apk.dex_files || []).join(', ')], ['ABIs', (a.apk.native_abis || []).join(', ')], [t('Assinaturas'), (a.apk.signatures || []).join(', ')]]),
      h('h2', {}, t('Permissões')), (a.apk.permissions || []).map((p) => h('div', {}, h('code', {}, p))));
    d.push(table([t('Entrada'), t('Tamanho'), t('Método'), 'SHA-256'], (a.entries || []).map((e) => [e.name, String(e.size), e.method, e.sha256 || ''])));
  }
  if (r.firmware) {
    const f = r.firmware;
    if (f.iso) d.push(h('h2', {}, 'ISO 9660'), kv([[t('Volume'), f.iso.volume_id], [t('Sistema'), f.iso.system_id], [t('Criada'), f.iso.created || '?'], ['Boot', (f.iso.el_torito || []).map((e) => e.platform).join(', ') || t('nenhum')]]));
    if ((f.partitions || []).length) d.push(h('h2', {}, t('Partições')), table([t('Esquema'), '#', t('Tipo'), t('Nome'), 'LBA', t('Setores')], f.partitions.map((p) => [p.scheme, String(p.index), p.type, p.name || '', String(p.start_lba), String(p.sectors)])));
    if ((f.high_entropy_regions || []).length) d.push(h('h2', {}, t('Alta entropia')), table([t('Início'), t('Fim'), t('Entropia')], f.high_entropy_regions.map((g) => [hex(g.start), hex(g.end), g.entropy.toFixed(2)])));
    d.push(h('h2', {}, t('Assinaturas')), table(['Offset', t('Nome')], (f.signatures || []).map((s) => [hex(s.offset), s.name])));
  }
  put(el, d.length ? d : h('p', { class: 'mut' }, t('Sem estrutura adicional para este tipo.')));
}

export function renderStrings(el, r) {
  put(el, h('p', { class: 'mut' }, t('{0} strings; mostrando {1}', r.strings_total || 0, (r.strings || []).length)),
    h('div', { class: 'strings mono' }, (r.strings || []).join('\n')));
}

export function renderGhidra(g) {
  return [h('h2', {}, t('Ghidra: {0} funções', g.function_count)),
    table([t('Função'), t('Endereço'), t('Tamanho')], (g.functions || []).slice(0, 300).map((f) => [f.name, f.entry, String(f.size)]))];
}

export function renderUrl(el, res) {
  const info = res.url;
  const out = [card(t('URL (inofensiva)'), kv([[t('URL (inofensiva)'), h('code', {}, info.defanged || '')], ['Host', info.host]]))];
  if (res.chain) {
    out.push(h('h2', {}, t('Redirecionamentos')), table(['URL', 'HTTP', t('Destino')], res.chain.map((x) => [x.url, String(x.status), x.location || ''])));
    out.push(kv([[t('Final'), res.final_url], [t('Tipo declarado'), res.content_type], [t('Nome sugerido'), res.suggested_filename || ''], [t('Quarentena'), res.quarantine_file || ''], ['SHA-256', h('code', {}, res.sha256 || '')]]));
    if (res.tls) out.push(h('h2', {}, 'TLS'), kv([[t('Assunto'), res.tls.subject], [t('Emissor'), res.tls.issuer], [t('Dias restantes'), String(res.tls.days_left)], [t('Versão'), res.tls.tls_version]]));
    if (res.html) out.push(h('h2', {}, t('Página (estático)')), kv([[t('Título'), res.html.title || ''], [t('Formulários'), t('{0} ({1} com senha)', res.html.forms, res.html.password_forms)], ['Scripts', String(res.html.scripts)], ['Iframes', String(res.html.iframes)]]));
  }
  out.push(h('h2', {}, t('Achados')), findingList(res.findings));
  if (res.quarantine_file) {
    out.push(h('button', { type: 'button', class: 'btn btn--ghost', 'data-path': res.quarantine_file, 'data-size': String(res.size || 0) }, t('Analisar o arquivo baixado')));
  }
  put(el, out);
}

export function renderNotices(list, shown, openCount) {
  const bellN = document.getElementById('bellN');
  bellN.textContent = String(openCount);
  bellN.classList.toggle('count--zero', openCount === 0);
  put(document.getElementById('noticeList'), shown.length ? shown.map((n) =>
    h('div', { class: 'notice' + (n.severity === 'warn' ? ' notice--warn' : '') },
      h('button', { type: 'button', class: 'btn btn--quiet btn--small notice__dismiss', 'data-id': n.id }, t('Dispensar')),
      h('h3', { class: 'notice__title' }, n.title), h('p', {}, n.body),
      (n.commands || []).map((c) => h('pre', {}, h('code', {}, c))))) : h('p', { class: 'mut' }, t('Tudo em ordem.')));
}

export function chatMessage(kind, text) { return h('div', { class: 'msg msg--' + kind }, text); }
