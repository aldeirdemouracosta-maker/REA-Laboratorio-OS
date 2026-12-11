// Browser test of the GUI (Playwright). Usage: NODE_PATH=$(npm root -g) node tests/ui/ui_test.js <dir>
// <dir> must contain the `rea` binary and a gs/ folder with sample.elf and a file named "<b>evil.txt".
const { chromium } = require('playwright');
const { spawn } = require('child_process');
const fs = require('fs');
(async () => {
  const S = process.argv[2];
  const p = spawn(S + '/rea', ['gui', '-root', S + '/gs', '-no-open'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let url = ''; const on = (d) => { const m = /(http:\/\/127\.0\.0\.1:\d+\/\?t=\w+)/.exec(String(d)); if (m) url = m[1]; };
  p.stdout.on('data', on); p.stderr.on('data', on);
  for (let i = 0; i < 50 && !url; i++) await new Promise((r) => setTimeout(r, 100));
  const b = await chromium.launch();
  const res = []; const ok = (n, c, x = '') => { res.push((c ? 'PASS ' : 'FAIL ') + n + (c ? '' : ' ' + x)); };
  const ctx = await b.newContext({ locale: 'en-US', viewport: { width: 1200, height: 900 }, acceptDownloads: true });
  const pg = await ctx.newPage();
  const errs = [], csp = [];
  pg.on('pageerror', (e) => errs.push(String(e)));
  pg.on('console', (m) => { const t = m.text(); if (/Content Security Policy|Refused to/i.test(t)) csp.push(t); else if (m.type() === 'error') errs.push(t); });
  await pg.goto(url); await pg.waitForSelector('#samples button');
  ok('no JS errors on load', errs.length === 0, errs.join('|'));
  ok('no CSP violations', csp.length === 0, csp.join('|'));
  // --- security: XSS payload in file name and content
  await pg.click('#samples button:has-text("evil")'); await pg.waitForSelector('#resumo .card');
  await pg.click('#tab-strings');
  ok('XSS: no execution', (await pg.evaluate(() => window.PWNED)) === undefined);
  ok('XSS: no injected img/script', (await pg.$$('#resumo img, #strings img, #sel img, script:not([src])')).length === 0);
  ok('XSS: payload shown as text', (await pg.textContent('#sel')).includes('<b>evil'));
  ok('no inline handler attributes in DOM', (await pg.evaluate(() => document.querySelectorAll('[onclick],[onerror],[onload]').length)) === 0);
  // --- keyboard: tabs pattern
  await pg.click('#tab-resumo'); await pg.focus('#tab-resumo');
  await pg.keyboard.press('ArrowRight');
  ok('ArrowRight selects next tab', await pg.getAttribute('#tab-detalhes', 'aria-selected') === 'true' && await pg.evaluate(() => document.activeElement.id) === 'tab-detalhes');
  await pg.keyboard.press('End');
  ok('End selects last tab', await pg.getAttribute('#tab-chat', 'aria-selected') === 'true' && await pg.isVisible('#chat') && !(await pg.isVisible('#resumo')));
  await pg.keyboard.press('Home');
  ok('Home selects first tab', await pg.getAttribute('#tab-resumo', 'aria-selected') === 'true');
  ok('roving tabindex', await pg.evaluate(() => [...document.querySelectorAll('[role=tab]')].filter((t) => t.tabIndex === 0).length) === 1);
  // --- keyboard: drop zone and samples
  await pg.focus('#drop');
  const [fc] = await Promise.all([pg.waitForEvent('filechooser', { timeout: 2000 }).catch(() => null), pg.keyboard.press('Enter')]);
  ok('drop zone opens file picker with Enter (real button)', !!fc);
  await pg.focus('#samples button'); await pg.keyboard.press('Enter');
  await pg.waitForSelector('#resumo .card');
  ok('sample selectable by keyboard', (await pg.getAttribute('#samples button[aria-current=true]', 'data-path')) !== null);
  await pg.reload(); await pg.waitForSelector('#samples button');
  await pg.keyboard.press('Tab');
  ok('first Tab stop is skip link', await pg.evaluate(() => document.activeElement.className) === 'skip-link');
  const outline = await pg.evaluate(() => { document.querySelector('#refresh').focus(); return getComputedStyle(document.querySelector('#refresh')).outlineStyle; });
  ok('focus-visible outline on buttons', outline !== 'none');
  // --- disabled states
  await pg.reload(); await pg.waitForSelector('#samples button');
  ok('export/ghidra disabled before selection', await pg.isDisabled('#exportBtn') && await pg.isDisabled('#runGhidra'));
  await pg.click('#samples button:has-text("sample.elf")'); await pg.waitForSelector('#resumo .card');
  ok('export enabled; Ghidra enabled for ELF', !(await pg.isDisabled('#exportBtn')) && !(await pg.isDisabled('#runGhidra')));
  // --- regression
  await pg.click('#tab-detalhes');
  ok('details show binary section table', (await pg.textContent('#detalhes')).includes('.text'));
  const [dl] = await Promise.all([pg.waitForEvent('download'), pg.click('#exportBtn')]);
  const head = fs.readFileSync(await dl.path()).subarray(0, 8).toString();
  ok('PDF export downloads', head.startsWith('%PDF-1.4') && dl.suggestedFilename().endsWith('.pdf'), head);
  await pg.click('#tab-link'); await pg.fill('#urlText', 'hxxp://exemplo[.]com/a.exe'); await pg.click('#urlForm button[type=submit]');
  await pg.waitForSelector('#urlOut .card');
  ok('offline URL check renders defanged URL', (await pg.textContent('#urlOut')).includes('exemplo'));
  if (await pg.getAttribute('#bell', 'aria-expanded') !== 'true') await pg.click('#bell');
  await pg.waitForSelector('#noticeList .notice');
  ok('bell aria-expanded true', await pg.getAttribute('#bell', 'aria-expanded') === 'true');
  const n0 = Number(await pg.textContent('#bellN'));
  await pg.click('#noticeList .notice__dismiss');
  ok('dismiss lowers badge', Number(await pg.textContent('#bellN')) === n0 - 1);
  ok('focus returns to bell after dismiss', await pg.evaluate(() => document.activeElement.id) === 'bell');
  await pg.reload(); await pg.waitForSelector('#samples button');
  ok('dismissal persists', Number(await pg.textContent('#bellN')) === n0 - 1);
  await pg.selectOption('#lang', 'pt'); await pg.waitForSelector('#samples button');
  ok('PT after switch', (await pg.textContent('#samplesTitle')) === 'Amostras' && (await pg.evaluate(() => document.documentElement.lang)) === 'pt-BR');
  await pg.selectOption('#lang', 'en'); await pg.waitForSelector('#samples button');
  // --- responsive
  for (const [w, h] of [[375, 700], [768, 900], [1440, 900]]) {
    await pg.setViewportSize({ width: w, height: h });
    await pg.click('#samples button:has-text("sample.elf")'); await pg.waitForSelector('#resumo .card');
    const o = await pg.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, cols: getComputedStyle(document.querySelector('.app-main')).gridTemplateColumns.split(' ').length }));
    ok(`no horizontal overflow at ${w}px (${o.sw}/${o.cw})`, o.sw <= o.cw);
    ok(w <= 900 ? `single column at ${w}px` : 'two columns at desktop', w <= 900 ? o.cols === 1 : o.cols === 2);
    await pg.screenshot({ path: `${S}/ui-${w}.png` });
  }
  await pg.emulateMedia({ reducedMotion: 'reduce' });
  ok('reduced motion stops mascot animation', await pg.evaluate(() => getComputedStyle(document.querySelector('.mole .eye')).animationName) === 'none');
  // --- CSP header and CSRF
  const base = url.replace(/\?t=.*/, '');
  const hdr = (await ctx.request.get(base)).headers()['content-security-policy'];
  ok('CSP still strict', !!hdr && hdr.includes("script-src 'self'") && hdr.includes("style-src 'self'") && !hdr.includes('unsafe'), hdr);
  const nox = await ctx.request.post(base + 'api/analyze', { data: { path: S + '/gs/sample.elf' } });
  ok('POST without X-REA refused', nox.status() === 403, String(nox.status()));
  ok('no errors overall', errs.length === 0, errs.join('|'));
  console.log(res.join('\n')); console.log(res.some((x) => x.startsWith('FAIL')) ? 'SOME FAILED' : 'ALL PASSED');
  await b.close(); p.kill();
})();
