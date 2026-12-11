// Tiny DOM helpers. Everything that originates from a sample, a URL or a model
// is inserted with createTextNode / textContent, never innerHTML.
export const $ = (id) => document.getElementById(id);
export function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else if (k === 'style') e.style.cssText = v; // CSSOM: allowed by the CSP
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
// replaceChildren accepting nested arrays of nodes/strings
export const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null));
export const fmtSize = (n) => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
export const hex = (n) => '0x' + Number(n).toString(16);
