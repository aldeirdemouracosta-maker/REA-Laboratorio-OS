// Behaviour only. Each export is an action name referenced from map.js and
// receives (event, element). Rendering lives in views.js. The engineering
// tools (analysis, Ghidra, URL, chat) are reached through the same /api/*
// endpoints as before; nothing here changes what they do.
import { $, put } from './dom.js';
import { api, upload, chatStream } from './api.js';
import { mood } from './mascot.js';
import * as v from './views.js';

const state = { current: null, report: null, sessionId: null, notices: [] };

// ---------- language
export function setLanguage() { localStorage.setItem('rea.lang', $('lang').value); location.reload(); }

// ---------- samples
export async function refreshSamples() {
  try {
    v.renderSamples($('samples'), await (await api('/api/samples')).json(), state.current && state.current.path);
  } catch (e) { mood('alert', t('Não consegui listar: {0}', e.message)); }
}
async function select(f) {
  state.current = f; state.report = null; state.sessionId = null;
  document.querySelectorAll('#samples button').forEach((b) => b.setAttribute('aria-current', String(b.dataset.path === f.path)));
  $('log').replaceChildren();
  $('sel').textContent = f.path;
  $('exportBtn').disabled = $('runGhidra').disabled = true;
  mood('working', t('Escavando {0}…', f.name));
  try {
    state.report = await (await api('/api/analyze', { path: f.path, format: 'json' })).json();
  } catch (e) { mood('alert', t('Erro: {0}', e.message)); return; }
  const r = state.report;
  v.renderSummary($('resumo'), r); v.renderDetails($('detalhes'), r); v.renderStrings($('strings'), r);
  $('exportBtn').disabled = false;
  $('runGhidra').disabled = !r.binary;
  const bad = (r.findings || []).filter((x) => x.severity !== 'info').length;
  if (!r.integrity_verified) mood('alert', t('Atenção: o hash mudou durante a análise!'));
  else if (bad) mood('alert', t('{0} ponto(s) de atenção encontrado(s).', bad));
  else mood('happy', t('Pronto! Nada de preocupante à primeira vista.'));
}
export function pickSample(ev) {
  const b = ev.target.closest('button[data-path]');
  if (b) select({ path: b.dataset.path, name: b.dataset.name, size: Number(b.dataset.size) });
}
export function openFilePicker() { $('file').click(); }
export function dragOver(ev) { ev.preventDefault(); $('drop').classList.add('drop--over'); }
export function dragLeave(ev) { ev.preventDefault(); $('drop').classList.remove('drop--over'); }
async function doUpload(file) {
  mood('working', t('Guardando uma cópia da amostra…'));
  try {
    const f = await upload(file);
    await refreshSamples();
    await select({ path: f.path, name: f.name, size: file.size });
  } catch (e) { mood('alert', t('Falha no envio: {0}', e.message)); }
}
export function dropFile(ev) { dragLeave(ev); if (ev.dataTransfer.files[0]) doUpload(ev.dataTransfer.files[0]); }
export function chooseFile() { const f = $('file').files[0]; if (f) doUpload(f); }

// ---------- tabs (WAI-ARIA tabs pattern with roving tabindex)
function activate(tab, focus) {
  document.querySelectorAll('#tabs [role=tab]').forEach((x) => {
    const on = x === tab;
    x.setAttribute('aria-selected', String(on));
    x.tabIndex = on ? 0 : -1;
    document.getElementById(x.getAttribute('aria-controls')).hidden = !on;
  });
  if (focus) tab.focus();
}
export function selectTab(ev) { const t = ev.target.closest('[role=tab]'); if (t) activate(t, false); }
export function tabKeys(ev) {
  const tabs = [...document.querySelectorAll('#tabs [role=tab]')];
  const i = tabs.indexOf(ev.target.closest('[role=tab]'));
  if (i < 0) return;
  const to = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[ev.key];
  if (to === undefined) return;
  ev.preventDefault();
  activate(tabs[to], true);
}

// ---------- export + Ghidra
export async function exportReport() {
  if (!state.current) return;
  const fmt = $('exportFmt').value;
  const r = await api('/api/analyze', { path: state.current.path, format: fmt, lang: LANG });
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement('a');
  a.href = url; a.download = 'relatorio-' + state.current.name + '.' + fmt;
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}
export async function runGhidra() {
  if (!state.current || !confirm(t('Rodar o Ghidra pode levar vários minutos. Continuar?'))) return;
  mood('working', t('Ghidra desmontando o binário…'));
  try {
    const g = await (await api('/api/ghidra', { path: state.current.path })).json();
    $('detalhes').append(...v.renderGhidra(g));
    mood('happy', t('Ghidra terminou! Veja na aba Detalhes.'));
  } catch (e) { mood('alert', t('Ghidra: {0}', e.message)); }
}

// ---------- chat
function addMsg(kind, text) { const m = v.chatMessage(kind, text); $('log').append(m); $('log').scrollTop = 1e9; return m; }
export async function sendChat(ev) {
  ev.preventDefault();
  const text = $('chatText').value.trim();
  if (!state.current) { mood('alert', t('Escolha uma amostra primeiro.')); return; }
  $('chatText').value = '';
  if (!state.sessionId) state.sessionId = crypto.randomUUID();
  if (text) addMsg('user', text);
  const out = addMsg('assistant', '');
  mood('working', t('Pensando…'));
  try {
    await chatStream({ session: state.sessionId, path: state.current.path, text, allow_ghidra: $('allowGhidra').checked, lang: LANG }, (e) => {
      if (e.type === 'delta') { out.textContent += e.text; $('log').scrollTop = 1e9; }
      else if (e.type === 'tool') addMsg('tool', t('ferramenta: {0}', e.name));
      else if (e.type === 'notice') addMsg('tool', e.text);
      else if (e.type === 'error') throw new Error(e.text);
    });
    mood('happy', t('Respondi! Quer saber mais?'));
  } catch (err) { out.textContent += '\n' + t('[erro] {0}', err.message); mood('alert', t('O chat falhou.')); state.sessionId = null; }
}

// ---------- link investigation
async function runUrl(fetchIt) {
  const url = $('urlText').value.trim();
  if (!url) return;
  if (fetchIt && !confirm(t('Baixar este link para a quarentena? Isso acessa a internet.'))) return;
  mood('working', fetchIt ? t('Baixando com cuidado…') : t('Examinando o endereço…'));
  try {
    const res = await (await api('/api/url', { url, fetch: fetchIt })).json();
    v.renderUrl($('urlOut'), res);
    const bad = (res.findings || []).filter((f) => f.severity === 'high').length;
    mood(bad ? 'alert' : 'happy', bad ? t('{0} achado(s) grave(s) neste link.', bad) : t('Link verificado.'));
  } catch (e) { put($('urlOut'), v.chatMessage('tool', e.message)); mood('alert', t('Não deu: {0}', e.message)); }
}
export function checkUrl(ev) { ev.preventDefault(); runUrl(false); }
export function fetchUrl() { runUrl(true); }
export async function analyzeQuarantined(ev) {
  const b = ev.target.closest('button[data-path]');
  if (!b) return;
  await refreshSamples();
  select({ path: b.dataset.path, name: b.dataset.path.split('/').pop(), size: Number(b.dataset.size) });
}

// ---------- notices
const DISMISS_KEY = 'rea.dismissed';
const dismissed = () => { try { return new Set(JSON.parse(localStorage.getItem(DISMISS_KEY) || '[]')); } catch (_) { return new Set(); } };
function paintNotices(showAll) {
  const gone = dismissed();
  const open = state.notices.filter((n) => !gone.has(n.id));
  v.renderNotices(state.notices, showAll ? state.notices : open, open.length);
  return open.length;
}
export async function loadNotices(announce) {
  try {
    state.notices = await (await api('/api/notices?lang=' + LANG)).json();
    const open = paintNotices(false);
    if (announce && open) { $('noticePanel').hidden = false; $('bell').setAttribute('aria-expanded', 'true'); mood('alert', t('Você tem {0} aviso(s). Dê uma olhada!', open)); }
  } catch (_) { /* notices are optional */ }
}
export function toggleNotices() { const p = $('noticePanel'); p.hidden = !p.hidden; $('bell').setAttribute('aria-expanded', String(!p.hidden)); }
export function dismissNotice(ev) {
  const b = ev.target.closest('button[data-id]');
  if (!b) return;
  const d = dismissed(); d.add(b.dataset.id); localStorage.setItem(DISMISS_KEY, JSON.stringify([...d]));
  paintNotices(false);
  $('bell').focus(); // the dismissed button no longer exists; keep keyboard focus somewhere sensible
}
export function restoreNotices() { localStorage.removeItem(DISMISS_KEY); paintNotices(false); }

// ---------- AI badge
export async function loadLlmBadge() {
  try {
    const l = await (await api('/api/llm')).json();
    $('llmBadge').textContent = l.length ? t('IA: {0}', l.map((x) => x.kind).join(', ')) : t('IA: nenhuma local');
  } catch (_) { $('llmBadge').textContent = t('IA: indisponível'); }
}
