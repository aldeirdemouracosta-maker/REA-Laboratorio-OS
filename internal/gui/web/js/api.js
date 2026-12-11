// Network layer: same-origin only, X-REA header on every POST (CSRF defence).
export async function api(path, body) {
  const r = await fetch(path, body === undefined ? { credentials: 'same-origin' } : {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-REA': '1' }, body: JSON.stringify(body),
  });
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).error || msg; } catch (_) { /* not JSON */ }
    throw new Error(msg);
  }
  return r;
}
export async function upload(file) {
  const fd = new FormData();
  fd.append('file', file);
  const r = await fetch('/api/upload', { method: 'POST', credentials: 'same-origin', headers: { 'X-REA': '1' }, body: fd });
  if (!r.ok) throw new Error((await r.json()).error);
  return r.json();
}
// Chat: newline-delimited JSON events; onEvent(ev) is called for each.
export async function chatStream(body, onEvent) {
  const r = await fetch('/api/chat', {
    method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-REA': '1' }, body: JSON.stringify(body),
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
      if (line) onEvent(JSON.parse(line));
    }
  }
}
