// VunScan UI check: readability (contrast) and layout, measured on the rendered pages.
//
//   node scripts/ui-check.js [base_url] [--shots DIR]
//
// Needs Node and Playwright with Chromium, and a running VunScan (e.g. `python scripts/demo.py`).
// Signs in with the demo setup (open_access = true); with accounts, set VUNSCAN_USER and VUNSCAN_PASSWORD.
//
// Contrast is measured on pixels, not CSS: for every visible text run the script reads the text
// colour (with the opacity of all its ancestors), then hides all text, screenshots, and takes the
// median colour under the text box. That includes glass, tints and the ambient background.
// Thresholds are WCAG 2.2 AA, which the Apple HIG Accessibility page also uses:
//   4.5:1 for normal text, 3:1 for large text (>= 24px, or >= 18.66px at weight >= 700).
// Disabled controls are exempt (WCAG 1.4.3).
// Non-text contrast (WCAG 1.4.11): the edge of every text field, dropdown and checkbox, every icon,
// and the keyboard focus ring must reach 3:1 against what surrounds them.
// Geometry, on whatever data is loaded (run it on `scripts/demo.py --stress` too):
//   spill     text or a child sticking out of its box (not a scroll area, not an ellipsis)
//   overlap   two pieces of text / controls drawn over each other in the same layer
//   wrap      a label meant to be one line (button, badge, tab, column header, nav item) breaking
//   truncated text cut with an ellipsis and no tooltip (title) showing the full value
//   wide      anything wider than the window
// Exit code 1 if anything fails.
const { chromium } = require('playwright');

const args = process.argv.slice(2);
const BASE = (args.find(a => /^https?:/.test(a)) || 'http://127.0.0.1:8080').replace(/\/$/, '');
const shotsAt = args.indexOf('--shots');
const SHOTS = shotsAt >= 0 ? args[shotsAt + 1] : null;
if (SHOTS) require('fs').mkdirSync(SHOTS, { recursive: true });
const IMPORT_CSV = 'Asset Group,Vendor,Model,Quantity,Version,Location\n' +
  'Fabric A,Cisco,MDS 9132T,2,9.4(2),DC1\n' +
  'Storage Zürich — Rack 22,Dell,PowerStore 1200T,1,,Building 7 / Floor 3\n' +
  'Bad row,Dell,PowerStore 500T,many,3.6,DC2\n' +
  'Fabric A,Cisco,MDS 9132T,3,9.4(2),DC1\n';
const PAGES = ['/', '/findings', '/findings?status=all', '/assets', '/assets?unchecked=1', '/assets/new', '/scans', '/sources',
               '/settings', '/people', '/account'];
const ONLY = (args.find(a => a.startsWith('--only=')) || '').slice(7);   // e.g. --only=desk13 to run one size
// 13" laptops: 1280x720 (Windows, 1920x1080 at 150%), 1366x768, 1440x900 (MacBook Air default); big: 1920x1080.
// Browser zoom: Z% on a 1280x800 window lays out like a (1280/Z x 800/Z) window, so zoom200 and zoom400
// are 200% and 400% (400% is the 320 px reflow width of WCAG 1.4.10: nothing may need sideways scrolling).
const VIEWPORTS = { desk13: [1280, 720], desk1366: [1366, 768], desk1440: [1440, 900], desk1920: [1920, 1080], phone: [390, 844],
                    zoom200: [640, 400], zoom400: [320, 200] };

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
    if (el.closest('label') && el.closest('label').querySelector('input:disabled') && !el.closest('small')) continue;   // a disabled choice's name; its help text is still checked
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
function geometry() {
  const out = [];
  const name = el => el.tagName.toLowerCase() + (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.') : '');
  // Inside a closed <details> only the summary is drawn: the rest keeps stale boxes that nobody sees.
  const folded = el => { const d = el.closest('details:not([open])'); return d && !el.closest('summary'); };
  const skip = el => el.closest('[hidden],dialog:not([open]),script,style,template,.sr-only') || folded(el);
  const layerOf = el => { for (let e = el; e; e = e.parentElement) { const p = getComputedStyle(e).position; if (p === 'fixed' || p === 'sticky' || e.tagName === 'DIALOG') return e; } return document.body; };
  const clipOf = el => {               // the part of el's box that its scrolling / clipping ancestors let through
    let r = el.getBoundingClientRect(); r = { l: r.left, t: r.top, r: r.right, b: r.bottom };
    for (let e = el.parentElement; e && e !== document.body; e = e.parentElement) {
      const cs = getComputedStyle(e);
      if (cs.overflowX !== 'visible' || cs.overflowY !== 'visible') { const c = e.getBoundingClientRect(); r = { l: Math.max(r.l, c.left), t: Math.max(r.t, c.top), r: Math.min(r.r, c.right), b: Math.min(r.b, c.bottom) }; }
    }
    return r.r - r.l > 1 && r.b - r.t > 1 ? r : null;
  };
  // spill + truncated
  for (const el of document.querySelectorAll('body *')) {
    if (skip(el)) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.display === 'contents' || cs.display.startsWith('inline') && !cs.display.includes('block') && !cs.display.includes('flex') || !el.clientWidth) continue;
    if (['INPUT', 'SELECT', 'TEXTAREA', 'svg', 'PRE'].includes(el.tagName)) continue;
    if (cs.textOverflow === 'ellipsis') {
      if (el.scrollWidth > el.clientWidth + 1 && !el.closest('[title]')) out.push({ kind: 'truncated', where: name(el), detail: `"${el.textContent.trim().slice(0, 40)}" cut, no tooltip` });
      continue;
    }
    if (cs.overflowX !== 'visible') continue;                     // scroll areas and clipped boxes are deliberate
    if (el.scrollWidth > el.clientWidth + 1) out.push({ kind: 'spill', where: name(el), detail: `content ${el.scrollWidth}px in a ${el.clientWidth}px box` });
  }
  // wrap: labels that must stay on one line
  const ONE_LINE = '.btn, .badge, th, .nav a, .seg a, .seg button, .chip, .st, .sev, .score, kbd, .count, .kpi .label, .eyebrow, .tabs a, .tabs button, .side-label, .back';
  for (const el of document.querySelectorAll(ONE_LINE)) {
    if (skip(el) || !el.getClientRects().length) continue;
    const range = document.createRange(); range.selectNodeContents(el);
    const tops = new Set([...range.getClientRects()].filter(r => r.width > 1 && r.height > 1).map(r => Math.round(r.top + r.height / 2)));
    const lines = [...tops].sort((a, b) => a - b).filter((t, i, a) => i === 0 || t - a[i - 1] > 6).length;
    if (lines > 1) out.push({ kind: 'wrap', where: name(el), detail: `"${el.textContent.trim().slice(0, 40)}" breaks onto ${lines} lines` });
  }
  // overlap: text runs and controls in the same layer must not be drawn over each other
  const atoms = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walker.nextNode());) {
    const el = n.parentElement; if (!n.nodeValue.trim() || !el || skip(el) || el.closest('select,option,svg')) continue;
    if (getComputedStyle(el).visibility !== 'visible') continue;
    const clip = clipOf(el); if (!clip) continue;
    const range = document.createRange(); range.selectNodeContents(n);
    for (const r of range.getClientRects()) {
      const b = { l: Math.max(r.left, clip.l), t: Math.max(r.top, clip.t), r: Math.min(r.right, clip.r), b: Math.min(r.bottom, clip.b) };
      if (b.r - b.l > 1 && b.b - b.t > 1) atoms.push({ el, b, layer: layerOf(el), text: n.nodeValue.trim().slice(0, 30) });
    }
  }
  for (const el of document.querySelectorAll('input:not([type=hidden]),select,textarea,svg,img')) {
    if (skip(el) || !el.getClientRects().length || getComputedStyle(el).visibility !== 'visible') continue;
    const b = clipOf(el); if (b) atoms.push({ el, b, layer: layerOf(el), text: '<' + el.tagName.toLowerCase() + '>' });
  }
  const seen = new Set();
  for (let i = 0; i < atoms.length; i++) for (let j = i + 1; j < atoms.length; j++) {
    const a = atoms[i], c = atoms[j];
    if (a.layer !== c.layer || a.el === c.el || a.el.contains(c.el) || c.el.contains(a.el)) continue;
    const w = Math.min(a.b.r, c.b.r) - Math.max(a.b.l, c.b.l), h = Math.min(a.b.b, c.b.b) - Math.max(a.b.t, c.b.t);
    if (w > 1.5 && h > 1.5) {
      const k = name(a.el) + '|' + name(c.el); if (seen.has(k)) continue; seen.add(k);
      out.push({ kind: 'overlap', where: `${name(a.el)} × ${name(c.el)}`, detail: `"${a.text}" over "${c.text}" (${Math.round(w)}×${Math.round(h)}px)` });
    }
  }
  return out;
}

function icons() {                     // svg icons: colour + box, for a 3:1 check against what is under them
  const out = [];
  const opacityOf = el => { let o = 1; for (let e = el; e && e.nodeType === 1; e = e.parentElement) o *= +getComputedStyle(e).opacity; return o; };
  for (const el of document.querySelectorAll('svg')) {
    const r = el.getBoundingClientRect();
    if (r.width < 10 || el.closest('[hidden],dialog:not([open]),button[disabled]') || r.bottom < 0 || r.top > innerHeight) continue;
    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    if (!hit || !(el === hit || el.contains(hit) || hit === el.parentElement)) continue;
    out.push({ x: r.left, y: r.top, w: r.width, h: r.height, color: getComputedStyle(el).color, op: opacityOf(el),
               where: 'svg icon in ' + (el.parentElement.tagName.toLowerCase() + '.' + String(el.parentElement.className).split(' ')[0]) });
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
    // on a desktop window, tables must fit their card: long values wrap or cut (with a tooltip), not scroll sideways
    if (vw >= 1200) for (const t of document.querySelectorAll('.table-wrap'))
      if (t.getClientRects().length && t.scrollWidth > t.clientWidth + 1) bad.push(`table scrolls sideways by ${t.scrollWidth - t.clientWidth}px`);
    return { scroll: document.documentElement.scrollWidth > vw, bad: [...new Set(bad)].slice(0, 5) };
  });
  if (lay.scroll || lay.bad.length) layout.push({ label, kind: 'wide', where: lay.bad.join(', ') || 'page', detail: 'wider than the window' });

  const items = await page.evaluate(collect);
  const edges = await page.evaluate(fieldEdges);
  const icons_ = await page.evaluate(icons);
  for (const g of await page.evaluate(geometry)) layout.push({ label, ...g });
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
  // icons: hidden with the text (they draw in currentColor), so 'bare' shows what is under them
  const ibg = await medianBackground(sampler, bare, icons_, vp.width, vp.height);
  icons_.forEach((it, i) => {
    const fg = parse(it.color), r = ratio(over(fg, ibg[i], fg.a * it.op), ibg[i]);
    if (r + 0.005 < 3) failures.push({ label, where: it.where, text: '(icon)', ratio: r.toFixed(2), need: 3, fg: hex(fg), bg: hex(ibg[i]), size: 0 });
  });
  await focusRings(page, sampler, label, failures);
  items.forEach((it, i) => {
    const fg = parse(it.color), bg = bgs[i];
    const text = over(fg, bg, fg.a * it.op);
    const r = ratio(text, bg);
    const large = it.size >= 24 || (it.size >= 18.66 && it.weight >= 700);
    const need = large ? 3 : 4.5;
    if (r + 0.005 < need) failures.push({ label, where: it.where, text: it.text, ratio: r.toFixed(2), need, fg: hex(text), bg: hex(bg), size: it.size });
  });
  return items.length + edges.length + icons_.length;
}

// Keyboard focus must be visible (WCAG 2.4.7, 1.4.11): every control gets a ring at least 2px wide
// (outline, or an outer box-shadow) whose colour reaches 3:1 against the pixels around the control.
// Up to 12 controls per page, spread over the page.
async function focusRings(page, sampler, label, failures) {
  const still = await page.addStyleTag({ content: '*,*::before,*::after{transition:none!important;animation:none!important}' });
  await page.keyboard.press('Tab');                      // last input = keyboard (modifier keys don't count)
  const res = await page.evaluate(() => {
    const all = [...document.querySelectorAll('a[href],button,input:not([type=hidden]),select,textarea,[tabindex="0"]')]
      .filter(el => !el.matches(':disabled'))   // disabled controls (also inside a disabled fieldset) can't take focus
      .filter(el => { const r = el.getBoundingClientRect(); if (r.width < 4 || r.left < 8 || r.top < 8 || r.bottom > innerHeight - 8 || el.closest('[hidden]')) return false;
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return hit && (hit === el || el.contains(hit)); });
    const step = Math.max(1, Math.ceil(all.length / 12));
    return all.filter((_, i) => i % step === 0).map(el => {
      el.focus({ preventScroll: true });
      const cs = getComputedStyle(el), r = el.getBoundingClientRect();
      let color = null, width = 0, off = 0;
      if (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) { color = cs.outlineColor; width = parseFloat(cs.outlineWidth); off = parseFloat(cs.outlineOffset) || 0; }
      else for (const sh of cs.boxShadow.split(/,(?![^(]*\))/)) {
        if (sh.includes('inset')) continue;
        const nums = sh.replace(/rgba?\([^)]*\)/, '').trim().split(/\s+/).map(parseFloat);
        if (nums.length >= 4 && nums[3] > width) { width = nums[3]; color = sh.match(/rgba?\([^)]*\)/)?.[0]; off = 0; }
      }
      el.blur();
      return { name: el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.split(' ')[0] : '') + (el.type ? `[${el.type}]` : ''),
               color, width, x: r.left - off - width / 2, y: r.top + r.height / 2, focused: true };
    });
  });
  if (!res.length) return;
  const vp = page.viewportSize();
  const shot = await page.screenshot();                  // nothing focused: what the ring is drawn over
  await still.evaluate(n => n.remove());
  const bg = await medianBackground(sampler, shot, res.map(t => ({ x: t.x, y: t.y, w: 0, h: 0 })), vp.width, vp.height);
  res.forEach((t, i) => {
    if (!t.color || t.width < 2) { failures.push({ label, where: t.name + ' focus', text: '(no visible focus ring)', ratio: '0.00', need: 3, fg: '-', bg: '-', size: 0 }); return; }
    const c = parse(t.color), r = ratio(over(c, bg[i], c.a), bg[i]);
    if (r + 0.005 < 3) failures.push({ label, where: t.name + ' focus ring', text: '(focus)', ratio: r.toFixed(2), need: 3, fg: hex(c), bg: hex(bg[i]), size: 0 });
  });
}

(async () => {
  const browser = await chromium.launch();
  const sampler = await (await browser.newContext()).newPage();
  const failures = [], layout = []; let checked = 0;
  for (const theme of ['light', 'dark']) for (const [vpName, [w, h]] of Object.entries(VIEWPORTS)) {
    if (ONLY && !ONLY.split(',').includes(vpName)) continue;
    // bypassCSP: the check injects a style to hide text; the app's own CSP forbids that, correctly
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, colorScheme: theme, bypassCSP: true });
    const page = await ctx.newPage();
    const errors = []; page.on('console', m => m.type() === 'error' && errors.push(m.text())); page.on('pageerror', e => errors.push(e.message));
    const tag = `${theme}/${vpName}`;
    await page.goto(BASE + '/login'); checked += await audit(page, sampler, `${tag} /login`, failures, layout);
    await page.fill('input[name=name]', process.env.VUNSCAN_USER || 'UI check');
    if (await page.$('input[name=password]')) await page.fill('input[name=password]', process.env.VUNSCAN_PASSWORD || '');
    await page.click('button.primary'); await page.waitForURL(BASE + '/');
    const role = (await (await page.request.get(BASE + '/api/whoami')).json()).role;   // viewers can't open /people
    const demo = (await page.request.get(BASE + '/people')).status() === 403;          // nor anyone in demo mode
    for (const p of PAGES.filter(p => !(p === '/people' && (demo || role !== 'admin')) && !(p === '/assets/new' && role === 'viewer'))) { await page.goto(BASE + p); checked += await audit(page, sampler, `${tag} ${p}`, failures, layout); }
    // the same pages with the sidebar hidden (wider content, floating show-sidebar button)
    await page.evaluate(() => localStorage.setItem('vunscan-sidebar', 'hidden'));
    for (const p of ['/', '/findings', '/assets']) { await page.goto(BASE + p); checked += await audit(page, sampler, `${tag} ${p} (sidebar hidden)`, failures, layout); }
    await page.evaluate(() => localStorage.setItem('vunscan-sidebar', 'shown'));
    // a finding page, the bulk bar, and the add sheet
    const attr = async (sel, a) => { const el = await page.$(sel); return el && el.getAttribute(a); };   // data may be empty
    await page.goto(BASE + '/findings'); const href = await attr('tbody tr[data-href]', 'data-href');
    if (href) { await page.goto(BASE + href); checked += await audit(page, sampler, `${tag} finding`, failures, layout); }
    await page.goto(BASE + '/assets'); const asset = await attr('tbody tr[data-href]', 'data-href');
    if (asset) { await page.goto(BASE + asset); checked += await audit(page, sampler, `${tag} asset edit`, failures, layout); }
    await page.goto(BASE + '/assets'); await page.click('[data-open-dialog=import]').catch(() => {});
    await page.waitForTimeout(300); checked += await audit(page, sampler, `${tag} import dialog`, failures, layout);
    // the import preview: one row each of add, update-by-name, a warning and an error
    const file = await page.$('#import input[type=file]');
    if (file) {
      await file.setInputFiles({ name: 'inventory.csv', mimeType: 'text/csv', buffer: Buffer.from(IMPORT_CSV) });
      await Promise.all([page.waitForURL(/\/assets\/import/), page.click('#import button.primary')]);
      checked += await audit(page, sampler, `${tag} import preview`, failures, layout);
    }
    // a scan's log, opened from the keyboard-reachable button in its row
    await page.goto(BASE + '/scans');
    if (await page.$('tbody tr[data-toggle-next] button')) {
      await page.click('tbody tr[data-toggle-next] button >> nth=0');
      checked += await audit(page, sampler, `${tag} scan log`, failures, layout);
    }
    await page.goto(BASE + '/findings');
    if (await page.$('tbody .sel')) { await page.check('tbody .sel >> nth=0'); checked += await audit(page, sampler, `${tag} bulk bar`, failures, layout); }
    await page.goto(BASE + '/'); await page.keyboard.press('Control+k'); await page.waitForTimeout(400);
    checked += await audit(page, sampler, `${tag} add sheet`, failures, layout);
    for (const tab of ['product', 'feed']) {
      if (await page.$(`[data-tab=${tab}]`)) { await page.click(`[data-tab=${tab}]`); await page.waitForTimeout(250); checked += await audit(page, sampler, `${tag} add sheet ${tab}`, failures, layout); }
    }
    if (errors.length) layout.push({ label: tag, kind: 'console', where: 'page', detail: errors.join(' | ') });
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
  const lg = new Map();
  for (const l of layout) {
    const k = `${l.kind}|${l.where}`;
    if (!lg.has(k)) lg.set(k, { ...l, labels: new Set() });
    lg.get(k).labels.add(l.label);
  }
  for (const g of lg.values())
    console.log(`LAYOUT ${g.kind.toUpperCase()}  ${g.where}  ${g.detail}  [${[...g.labels].slice(0, 3).join('; ')}${g.labels.size > 3 ? ` +${g.labels.size - 3}` : ''}]`);
  console.log(groups.size || lg.size ? `FAIL: ${groups.size} contrast, ${lg.size} layout` : 'PASS');
  process.exit(groups.size || lg.size ? 1 : 0);
})();
