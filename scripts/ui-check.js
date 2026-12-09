// VunScan UI check: readability (contrast) and layout, measured on the rendered pages.
//
//   node scripts/ui-check.js [base_url] [--shots DIR]
//
// Needs Node and Playwright with Chromium, and a running VunScan (e.g. `python scripts/demo.py`).
// Signs in with the demo setup (open_access = true); with a password, set VUNSCAN_PASSWORD.
//
// Contrast is measured on pixels, not CSS: for every visible text run the script reads the text
// colour (with the opacity of all its ancestors), then hides all text, screenshots, and takes the
// median colour under the text box. That includes glass, tints and the ambient background.
// Thresholds are WCAG 2.2 AA, which the Apple HIG Accessibility page also uses:
//   4.5:1 for normal text, 3:1 for large text (>= 24px, or >= 18.66px at weight >= 700).
// Disabled controls are exempt (WCAG 1.4.3).
// Non-text contrast (WCAG 1.4.11): the edge of every text field, dropdown and checkbox must reach
// 3:1 against what surrounds it, so controls can be found. Exit code 1 if anything fails.
const { chromium } = require('playwright');

const args = process.argv.slice(2);
const BASE = (args.find(a => /^https?:/.test(a)) || 'http://127.0.0.1:8080').replace(/\/$/, '');
const shotsAt = args.indexOf('--shots');
const SHOTS = shotsAt >= 0 ? args[shotsAt + 1] : null;
const PAGES = ['/', '/findings', '/findings?status=all', '/assets', '/assets/new', '/scans', '/sources', '/settings'];
const VIEWPORTS = { desk: [1440, 900], lap: [1180, 800], phone: [390, 844] };

// ---- runs inside the page ----
function collect() {
  const out = [];
  const opacityOf = el => { let o = 1; for (let e = el; e && e.nodeType === 1; e = e.parentElement) o *= +getComputedStyle(e).opacity; return o; };
  const visible = (el, r) => {
    const x = r.left + Math.min(r.width / 2, 6), y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
    const hit = document.elementFromPoint(x, y);
    return hit && (el === hit || el.contains(hit));   // not clipped, not covered
  };
  const add = (el, r, color, text, cs) => {
    if (r.width < 2 || r.height < 4) return;
    out.push({ x: r.left, y: r.top, w: r.width, h: r.height, color, op: opacityOf(el), text: text.slice(0, 48),
      size: parseFloat(cs.fontSize), weight: +cs.fontWeight,
      where: el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : '') +
             ' < ' + (el.parentElement ? el.parentElement.tagName.toLowerCase() + (el.parentElement.className ? '.' + String(el.parentElement.className).trim().split(/\s+/)[0] : '') : '') });
  };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walker.nextNode());) {
    const text = n.nodeValue.trim();
    const el = n.parentElement;
    if (!text || !el || el.closest('script,style,template,[hidden],option,select')) continue;
    if (el.closest('button[disabled],input[disabled],fieldset[disabled],[aria-disabled=true]')) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility !== 'visible') continue;
    const range = document.createRange(); range.selectNodeContents(n);
    for (const r of range.getClientRects()) if (visible(el, r)) { add(el, r, cs.color, text, cs); break; }
  }
  // form values and placeholders (rendered by the control, not a text node)
  for (const el of document.querySelectorAll('input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=file]),textarea,select')) {
    if (el.disabled) continue;
    const r = el.getBoundingClientRect(); if (!visible(el, r)) continue;
    const cs = getComputedStyle(el);
    const inner = { left: r.left + 10, top: r.top + r.height * .3, width: Math.min(r.width - 20, 140), height: r.height * .4 };
    if (el.tagName === 'SELECT') add(el, inner, cs.color, el.options[el.selectedIndex]?.text || '', cs);
    else if (el.value) add(el, inner, cs.color, el.value, cs);
    else if (el.placeholder) add(el, inner, getComputedStyle(el, '::placeholder').color, '[placeholder] ' + el.placeholder, cs);
  }
  return out;
}
function fieldEdges() {
  const out = [];
  for (const el of document.querySelectorAll('input:not([type=hidden]):not([type=file]),select,textarea')) {
    if (el.disabled || el === document.activeElement || (el.type === 'checkbox' || el.type === 'radio') && el.checked) continue;
    const r = el.getBoundingClientRect(), y = r.top + r.height / 2;
    if (!r.width || r.left < 3 || y < 0 || y >= innerHeight) continue;
    const hit = document.elementFromPoint(r.left + 2, y); if (hit !== el) continue;
    // the edge pixel can be blended across two device pixels (fractional x, round shapes): sample the
    // strip from 1px outside to 2px inside and keep the one that stands out most from the surroundings
    out.push({ edge: [r.left - 0.5, r.left + 0.5, r.left + 1.5].map(x => [x, y]), outside: [r.left - 3.5, y], where: el.tagName.toLowerCase() + (el.type ? `[${el.type}]` : '') + (el.name ? `[name=${el.name}]` : '') });
  }
  return out;
}

// ---- colour maths ----
const parse = c => { const m = c.match(/[\d.]+/g).map(Number); return { r: m[0], g: m[1], b: m[2], a: m.length > 3 ? m[3] : 1 }; };
const lin = v => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
const lum = ({ r, g, b }) => 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
const over = (f, b, a) => ({ r: f.r * a + b.r * (1 - a), g: f.g * a + b.g * (1 - a), b: f.b * a + b.b * (1 - a) });
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const hex = c => '#' + [c.r, c.g, c.b].map(v => Math.round(v).toString(16).padStart(2, '0')).join('');

async function medianBackground(sampler, png, boxes, w, h) {
  return sampler.evaluate(async ({ b64, boxes, w, h }) => {
    const img = new Image(); img.src = 'data:image/png;base64,' + b64; await img.decode();
    const c = document.createElement('canvas'); c.width = w; c.height = h;
    const ctx = c.getContext('2d'); ctx.drawImage(img, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;
    return boxes.map(bx => {
      const px = [];
      // a box (w/h > 0) is sampled on a grid; a point (w = h = 0) is exactly one pixel
      const x0 = Math.max(0, Math.floor(bx.x)), x1 = bx.w ? Math.min(w - 1, Math.ceil(bx.x + bx.w)) : x0;
      const y0 = Math.max(0, Math.floor(bx.y)), y1 = bx.h ? Math.min(h - 1, Math.ceil(bx.y + bx.h)) : y0;
      const sx = Math.max(1, Math.floor((x1 - x0) / 24)), sy = Math.max(1, Math.floor((y1 - y0) / 6));
      for (let y = y0; y <= y1; y += sy) for (let x = x0; x <= x1; x += sx) { const i = (y * w + x) * 4; px.push([data[i], data[i + 1], data[i + 2]]); }
      px.sort((a, b) => (a[0] * .3 + a[1] * .59 + a[2] * .11) - (b[0] * .3 + b[1] * .59 + b[2] * .11));
      const m = px[px.length >> 1] || [0, 0, 0];
      return { r: m[0], g: m[1], b: m[2] };
    });
  }, { b64: png.toString('base64'), boxes, w, h });
}

const HIDE_TEXT = `*,*::before,*::after{color:transparent!important;-webkit-text-fill-color:transparent!important;text-shadow:none!important;caret-color:transparent!important}
  ::placeholder{color:transparent!important} *{transition:none!important;animation:none!important}`;

async function audit(page, sampler, label, failures, layout) {
  await page.waitForTimeout(250);
  // layout: nothing may push the page wider than the window
  const lay = await page.evaluate(() => {
    const vw = document.documentElement.clientWidth, bad = [];
    for (const el of document.querySelectorAll('body *')) {
      if (el.closest('.table-wrap,dialog:not([open]),[hidden]')) continue;
      const r = el.getBoundingClientRect();
      if (r.width && r.right > vw + 1) bad.push(el.tagName.toLowerCase() + '.' + String(el.className).split(' ')[0]);
    }
    return { scroll: document.documentElement.scrollWidth > vw, bad: [...new Set(bad)].slice(0, 5) };
  });
  if (lay.scroll || lay.bad.length) layout.push(`${label}: wider than the window ${lay.bad.join(', ')}`);

  const items = await page.evaluate(collect);
  const edges = await page.evaluate(fieldEdges);
  const shot = await page.screenshot();
  const style = await page.addStyleTag({ content: HIDE_TEXT });
  await page.waitForTimeout(60);
  const bare = await page.screenshot();
  await style.evaluate(n => n.remove());
  if (SHOTS) require('fs').writeFileSync(`${SHOTS}/${label.replace(/[^\w-]+/g, '_')}.png`, shot);
  const vp = page.viewportSize();
  const bgs = await medianBackground(sampler, bare, items, vp.width, vp.height);
  const px = await medianBackground(sampler, bare, edges.flatMap(e => [...e.edge, e.outside].map(([x, y]) => ({ x, y, w: 0, h: 0 }))), vp.width, vp.height);
  edges.forEach((e, i) => {
    const o = px[4 * i + 3], best = [0, 1, 2].map(k => px[4 * i + k]).reduce((a, c) => ratio(c, o) > ratio(a, o) ? c : a);
    const r = ratio(best, o);
    if (r + 0.005 < 3) failures.push({ label, where: e.where + ' edge', text: '(control boundary)', ratio: r.toFixed(2), need: 3, fg: hex(best), bg: hex(o), size: 0 });
  });
  items.forEach((it, i) => {
    const fg = parse(it.color), bg = bgs[i];
    const text = over(fg, bg, fg.a * it.op);
    const r = ratio(text, bg);
    const large = it.size >= 24 || (it.size >= 18.66 && it.weight >= 700);
    const need = large ? 3 : 4.5;
    if (r + 0.005 < need) failures.push({ label, where: it.where, text: it.text, ratio: r.toFixed(2), need, fg: hex(text), bg: hex(bg), size: it.size });
  });
  return items.length + edges.length;
}

(async () => {
  const browser = await chromium.launch();
  const sampler = await (await browser.newContext()).newPage();
  const failures = [], layout = []; let checked = 0;
  for (const theme of ['light', 'dark']) for (const [vpName, [w, h]] of Object.entries(VIEWPORTS)) {
    // bypassCSP: the check injects a style to hide text; the app's own CSP forbids that, correctly
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, colorScheme: theme, bypassCSP: true });
    const page = await ctx.newPage();
    const errors = []; page.on('console', m => m.type() === 'error' && errors.push(m.text())); page.on('pageerror', e => errors.push(e.message));
    const tag = `${theme}/${vpName}`;
    await page.goto(BASE + '/login'); checked += await audit(page, sampler, `${tag} /login`, failures, layout);
    await page.fill('input[name=name]', 'UI check');
    if (await page.$('input[name=password]')) await page.fill('input[name=password]', process.env.VUNSCAN_PASSWORD || '');
    await page.click('button.primary'); await page.waitForURL(BASE + '/');
    for (const p of PAGES) { await page.goto(BASE + p); checked += await audit(page, sampler, `${tag} ${p}`, failures, layout); }
    // a finding page, the bulk bar, and the add sheet
    await page.goto(BASE + '/findings'); const href = await page.getAttribute('tbody tr[data-href]', 'data-href');
    if (href) { await page.goto(BASE + href); checked += await audit(page, sampler, `${tag} finding`, failures, layout); }
    await page.goto(BASE + '/findings'); await page.check('tbody .sel >> nth=0');
    checked += await audit(page, sampler, `${tag} bulk bar`, failures, layout);
    await page.goto(BASE + '/'); await page.keyboard.press('Control+k'); await page.waitForTimeout(400);
    checked += await audit(page, sampler, `${tag} add sheet`, failures, layout);
    if (errors.length) layout.push(`${tag}: console errors: ${errors.join(' | ')}`);
    await ctx.close();
  }
  await browser.close();

  // one line per distinct problem (same element style, colour pair) with where it shows up
  const groups = new Map();
  for (const f of failures) {
    const k = `${f.where}|${f.fg}|${f.bg}`;
    if (!groups.has(k)) groups.set(k, { ...f, labels: new Set() });
    groups.get(k).labels.add(f.label);
  }
  console.log(`Checked ${checked} text runs and control edges.`);
  for (const g of [...groups.values()].sort((a, b) => a.ratio - b.ratio))
    console.log(`CONTRAST ${g.ratio}:1 < ${g.need}  ${g.fg} on ${g.bg}  ${g.size}px  ${g.where}  "${g.text}"  [${[...g.labels].slice(0, 3).join('; ')}${g.labels.size > 3 ? ` +${g.labels.size - 3}` : ''}]`);
  for (const l of layout) console.log('LAYOUT ' + l);
  console.log(groups.size || layout.length ? `FAIL: ${groups.size} contrast, ${layout.length} layout` : 'PASS');
  process.exit(groups.size || layout.length ? 1 : 0);
})();
