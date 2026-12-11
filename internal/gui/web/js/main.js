// Bootstrap: binds the declarative UI map (map.js) to the actions (actions.js).
import { COMPONENTS, OUTPUTS } from './map.js';
import * as actions from './actions.js';

applyStatic();
document.getElementById('lang').value = LANG;

const problems = [];
for (const [name, c] of Object.entries(COMPONENTS)) {
  const el = document.querySelector(c.el);
  if (!el) { problems.push('missing element for ' + name + ' (' + c.el + ')'); continue; }
  for (const [ev, action] of Object.entries(c.events)) {
    const fn = actions[action];
    if (typeof fn !== 'function') { problems.push('missing action ' + action + ' for ' + name); continue; }
    el.addEventListener(ev, (e) => fn(e, el));
  }
}
for (const sel of OUTPUTS) if (!document.querySelector(sel)) problems.push('missing output ' + sel);
if (problems.length) console.error('UI map problems:', problems);

actions.refreshSamples();
actions.loadNotices(true);
actions.loadLlmBadge();
setInterval(() => actions.loadNotices(false), 60000);
