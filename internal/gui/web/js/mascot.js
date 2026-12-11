import { $ } from './dom.js';
// Mascot states: idle, working, alert, happy (CSS in css/mascot.css).
export function mood(state, text) {
  $('mole').setAttribute('class', 'mole ' + state);
  if (text) $('bubble').textContent = text;
}
