/* VunScan UI behaviour - vanilla JS, no dependencies. */
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];

  // durations on scan page
  $$('.dur').forEach(el => {
    if (!el.dataset.b) { el.textContent = '…'; return; }
    const s = (new Date(el.dataset.b) - new Date(el.dataset.a)) / 1000;
    el.textContent = s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  });

  // filters auto-submit
  const ff = $('#filter-form');
  if (ff) $$('select, input[type=checkbox]', ff).forEach(el => el.addEventListener('change', () => ff.submit()));

  // ---------- finding page ----------
  // Old links (/findings#f12) used to open a side panel; send them to the finding's own page.
  const old = location.hash.match(/^#f(\d+)$/);
  if (old) location.replace(`/findings/${old[1]}`);

  async function postStatus(payload) {
    const r = await fetch('/api/findings/status', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || 'Could not save');
    return j;
  }

  (function wireStatusForm() {
    const f = $('#status-form');
    if (!f) return;
    const ok = $('#status-ok', f);
    if (sessionStorage.getItem('vunscan-saved') === f.dataset.id) { ok.hidden = false; sessionStorage.removeItem('vunscan-saved'); }
    const until = $('#until-field', f);
    const sync = () => { until.hidden = f.status.value !== 'risk_accepted'; };
    $$('input[name=status]', f).forEach(i => i.addEventListener('change', sync));
    sync();
    if (!f.accepted_until.value) {
      const d = new Date(); d.setDate(d.getDate() + 90); f.accepted_until.value = d.toISOString().slice(0, 10);
    }
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#status-error', f);
      err.hidden = true;
      const ids = [f.dataset.id];
      const all = f.apply_all;
      if (all && all.checked) ids.push(...all.value.split(','));
      try {
        await postStatus({ ids, status: f.status.value, note: f.note.value, accepted_until: f.accepted_until.value,
                           owner: f.owner.value, ticket: f.ticket.value });
        sessionStorage.setItem('vunscan-saved', f.dataset.id);
        location.reload();
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    });
  })();

  // ---------- bulk select ----------
  const bulk = $('#bulk');
  if (bulk) {
    const boxes = $$('.sel');
    const selAll = $('#sel-all');
    const upd = () => {
      const n = boxes.filter(b => b.checked).length;
      $('#bulk-n').textContent = `${n} selected`;
      bulk.classList.toggle('on', n > 0);
      boxes.forEach(b => b.closest('tr').classList.toggle('sel', b.checked));
    };
    boxes.forEach(b => b.addEventListener('change', upd));
    if (selAll) selAll.addEventListener('change', e => { boxes.forEach(b => (b.checked = e.target.checked)); upd(); });
    $('#bulk-clear').addEventListener('click', () => { boxes.forEach(b => (b.checked = false)); if (selAll) selAll.checked = false; upd(); });
    $('#bulk-go').addEventListener('click', async () => {
      const ids = boxes.filter(b => b.checked).map(b => b.value);
      const status = $('#bulk-status').value;
      const payload = { ids, status, note: '' };
      if (['risk_accepted', 'not_affected', 'mitigated', 'eol'].includes(status)) {
        payload.note = prompt('Justification (recorded with your name):') || '';
        if (!payload.note) return;
      }
      if (status === 'risk_accepted') {
        const d = new Date(); d.setDate(d.getDate() + 90);
        payload.accepted_until = prompt('Accept until (YYYY-MM-DD, max 1 year):', d.toISOString().slice(0, 10));
        if (!payload.accepted_until) return;
      }
      try { await postStatus(payload); location.reload(); } catch (ex) { alert(ex.message); }
    });
  }

  // ---------- asset form ----------
  const af = $('#asset-form');
  const presetsEl = $('#presets-data');
  const PRESETS = presetsEl ? JSON.parse(presetsEl.textContent) : {};
  if (af) {
    const box = $('#idents'), hidden = $('#identifiers');
    const parts = { o: 'OS / firmware', a: 'Application', h: 'Hardware' };
    const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    function addRow(val = '') {
      const [main, upd = ''] = val.split('#');
      const [key, ver = ''] = main.split('@');
      const [part = 'o', ...rest] = key.split(':');
      const r = document.createElement('div');
      r.className = 'ident-row';
      r.innerHTML = `
        <select aria-label="Type">${Object.entries(parts).map(([k, l]) => `<option value="${k}" ${k === part ? 'selected' : ''}>${l}</option>`).join('')}</select>
        <input class="mono" aria-label="vendor:product" placeholder="vendor:product  e.g. cisco:nx-os" value="${esc(rest.join(':'))}">
        <input class="mono" aria-label="Version" placeholder="version (inherit)" value="${esc(ver)}">
        <input class="mono" aria-label="Update" placeholder="update" value="${esc(upd)}">
        <button type="button" class="btn ghost sm" aria-label="Remove identifier">✕</button>`;
      r.querySelector('button').onclick = () => box.removeChild(r);
      const sel = r.querySelector('select');
      const syncHw = () => { r.children[2].disabled = r.children[3].disabled = sel.value === 'h'; };
      sel.onchange = syncHw; syncHw();
      box.appendChild(r);
      return r;
    }
    const initial = hidden.value.split('\n').filter(Boolean);
    (initial.length ? initial : ['']).forEach(v => addRow(v));
    $('#add-ident').onclick = () => addRow('').children[1].focus();

    af.addEventListener('submit', () => {
      hidden.value = $$('.ident-row', box).map(r => {
        const [p, k, v, u] = [...r.children].map(c => (c.value || '').trim());
        if (!k) return '';
        let s = `${p}:${k}`;
        if (v && p !== 'h') s += `@${v}`;
        if (u && p !== 'h') s += `#${u}`;
        return s;
      }).filter(Boolean).join('\n');
    });

    $$('[data-preset]').forEach(b => b.addEventListener('click', () => {
      const p = PRESETS[b.dataset.preset];
      $$('[data-preset]').forEach(x => x.classList.toggle('on', x === b));
      $('#preset').value = p.key;
      af.category.value = p.category;
      if (!af.vendor.value) af.vendor.value = p.vendor;
      $('#version-hint').textContent = p.version_hint;
      box.innerHTML = '';
      const model = af.model.value.toLowerCase();
      let hw = '';
      for (const [pat, name] of Object.entries(p.hw || {})) if (new RegExp(pat).test(model)) { hw = name; break; }
      const ids = p.identifiers.filter(t => !t.includes('{hw}') || hw).map(t =>
        t.replace('{hw}', hw).replace('@{v}', '').replace('#{u}', ''));
      (ids.length ? ids : ['']).forEach(v => addRow(v));
      if (!af.keywords.value) af.keywords.value = p.keywords.join(', ');
    }));

    $('#cpe-go').onclick = async () => {
      const q = $('#cpe-q').value.trim();
      const out = $('#cpe-results');
      if (!q) return;
      out.innerHTML = '<p class="muted small">Searching NVD…</p>';
      const r = await fetch(`/api/cpe-search?q=${encodeURIComponent(q)}`);
      const j = await r.json();
      if (!r.ok) { out.innerHTML = `<div class="banner err">${esc(j.error)}</div>`; return; }
      if (!j.results.length) { out.innerHTML = '<p class="muted small">No matches in the NVD dictionary.</p>'; return; }
      out.innerHTML = '<div class="cpe-results">' + j.results.map(x =>
        `<button type="button" data-k="${esc(x.key)}"><span class="mono">${esc(x.key)}</span><div class="small muted">${esc(x.title)}</div></button>`).join('') + '</div>';
      $$('button', out).forEach(b => b.onclick = () => { addRow(b.dataset.k); out.innerHTML = ''; });
    };
    $('#cpe-q').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); $('#cpe-go').click(); } });
  }


  // ---------- Add sheet (asset / product type / feed) ----------
  const sheet = $('#add-sheet');
  if (sheet) {
    const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const msg = (form, text, ok) => { const m = $('[data-msg]', form); m.className = ok ? 'ok-msg' : 'err-msg'; m.textContent = text || ''; };
    async function api(url, body, method = 'POST') {
      const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `Request failed (${r.status})`);
      return j;
    }
    function tab(name) {
      $$('[data-tab]', sheet).forEach(b => b.setAttribute('aria-selected', b.dataset.tab === name));
      $$('.tab-pane', sheet).forEach(p => (p.hidden = p.dataset.pane !== name));
      const first = $(`[data-pane=${name}] input`, sheet);
      if (first) setTimeout(() => first.focus(), 30);
    }
    $$('[data-tab]', sheet).forEach(b => b.addEventListener('click', () => tab(b.dataset.tab)));
    $$('[data-goto]', sheet).forEach(a => a.addEventListener('click', e => { e.preventDefault(); tab(a.dataset.goto); }));
    $$('[data-close-sheet]', sheet).forEach(b => b.addEventListener('click', () => sheet.close()));
    sheet.addEventListener('click', e => { if (e.target === sheet) sheet.close(); });

    let catalog = [];
    async function open(which = 'asset') {
      if (!sheet.open) sheet.showModal();
      tab(which);
      const j = await fetch('/api/catalog').then(r => r.json());
      catalog = j.products;
      renderProducts();
    }
    $$('[data-open-add]').forEach(b => b.addEventListener('click', () => open(b.dataset.openAdd || 'asset')));
    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); sheet.open ? sheet.close() : open(); }
    });

    // asset: pick product
    const q = $('#prod-q'), list = $('#prod-list');
    let picked = null, cursor = 0;
    function renderProducts() {
      const t = q.value.trim().toLowerCase();
      const rows = catalog.filter(p => !t || (p.label + ' ' + p.vendor + ' ' + p.category + ' ' + p.identifiers.join(' ')).toLowerCase().includes(t));
      cursor = Math.min(cursor, Math.max(rows.length - 1, 0));
      list.innerHTML = rows.map((p, i) => `<button type="button" role="option" data-key="${esc(p.key)}" class="${i === cursor ? 'active' : ''}">
          <div><div class="t">${esc(p.label)}${p.builtin ? '' : ' <span class="badge accent">custom</span>'}</div>
          <div class="s">${esc(p.category)} · ${esc(p.identifiers.map(x => x.split('@')[0]).join('  ') || 'keywords: ' + p.keywords.join(', '))}</div></div>
          <span class="chev">›</span></button>`).join('') || '<div class="empty compact">No match. <a href="#" data-goto2>Create a product type</a></div>';
      $$('button', list).forEach(b => b.addEventListener('click', () => pick(b.dataset.key)));
      const g = $('[data-goto2]', list); if (g) g.onclick = e => { e.preventDefault(); $('#np-label').value = q.value; $('#np-q').value = q.value; tab('product'); };
    }
    q.addEventListener('input', () => { cursor = 0; renderProducts(); });
    q.addEventListener('keydown', e => {
      const btns = $$('button', list);
      if (e.key === 'ArrowDown') { cursor = Math.min(cursor + 1, btns.length - 1); renderProducts(); e.preventDefault(); }
      if (e.key === 'ArrowUp') { cursor = Math.max(cursor - 1, 0); renderProducts(); e.preventDefault(); }
      if (e.key === 'Enter') { e.preventDefault(); if (btns[cursor]) pick(btns[cursor].dataset.key); }
    });
    function pick(key) {
      picked = catalog.find(p => p.key === key);
      $('#asset-step1').hidden = true; $('#asset-step2').hidden = false;
      $('#picked-label').textContent = picked.label;
      $('#picked-ids').textContent = picked.identifiers.map(x => x.split('@')[0]).join('  ') || 'keyword watch: ' + picked.keywords.join(', ');
      $('#qa-hint').textContent = picked.version_hint || '';
      $('#qa-name').placeholder = picked.label;
      $('#qa-save').disabled = false;
      setTimeout(() => $('#qa-name').focus(), 20);
    }
    $('#change-prod').onclick = () => { picked = null; $('#asset-step1').hidden = false; $('#asset-step2').hidden = true; $('#qa-save').disabled = true; q.focus(); };
    $('#add-asset').addEventListener('submit', async e => {
      e.preventDefault();
      const f = e.target;
      try {
        await api('/api/assets/quick', { product: picked.key, name: f.name.value, model: f.model.value, version: f.version.value,
          version_update: f.version_update.value, quantity: f.quantity.value, build: f.build.value, location: f.location.value });
        msg(f, 'Added. It will be checked on the next scan.', true);
        setTimeout(() => location.reload(), 700);
      } catch (ex) { msg(f, ex.message); }
    });

    // product type
    const chosen = new Set();
    function chips() {
      const box = $('#np-chips');
      box.innerHTML = chosen.size ? [...chosen].map(c => `<span class="chip">${esc(c)}<button type="button" data-rm="${esc(c)}" aria-label="Remove">×</button></span>`).join('')
        : '<span class="faint small">Nothing yet.</span>';
      $$('[data-rm]', box).forEach(b => b.onclick = () => { chosen.delete(b.dataset.rm); chips(); });
    }
    $('#np-add-manual').onclick = () => { const v = $('#np-manual').value.trim(); if (v) { chosen.add(v); $('#np-manual').value = ''; chips(); } };
    $('#np-search').onclick = async () => {
      const box = $('#np-results'), form = $('#add-product');
      const term = $('#np-q').value.trim() || $('#np-label').value.trim();
      if (!term) return;
      box.hidden = false; box.innerHTML = '<div class="empty compact">Searching NVD…</div>';
      try {
        const r = await fetch(`/api/cpe-search?q=${encodeURIComponent(term)}`);
        const j = await r.json();
        if (!r.ok) throw new Error(j.error);
        box.innerHTML = j.results.map(x => `<button type="button" data-k="${esc(x.key)}"><div><div class="t">${esc(x.title)}</div><div class="s">${esc(x.key)}</div></div><span class="chev">＋</span></button>`).join('')
          || '<div class="empty compact">Nothing in NVD under that name — try fewer words, or use keywords.</div>';
        $$('[data-k]', box).forEach(b => b.onclick = () => { chosen.add(b.dataset.k); chips(); b.classList.add('active'); });
        msg(form, '');
      } catch (ex) { box.hidden = true; msg(form, ex.message); }
    };
    $('#np-q').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); $('#np-search').click(); } });
    $('#add-product').addEventListener('submit', async e => {
      e.preventDefault();
      const f = e.target;
      try {
        const j = await api('/api/products', { label: $('#np-label').value, category: $('#np-cat').value, identifiers: [...chosen],
          keywords: $('#np-kw').value.split(','), match: $('#np-match').value, version_hint: $('#np-hint').value,
          vendor: ([...chosen][0] || '').split(':')[1] || '' });
        const r = await fetch('/api/catalog').then(r => r.json()); catalog = r.products;
        chosen.clear(); chips(); f.reset();
        tab('asset'); pick(j.key);
      } catch (ex) { msg(f, ex.message); }
    });

    // feed
    $$('[data-feed]', sheet).forEach(b => b.addEventListener('click', () => {
      const d = JSON.parse(b.dataset.feed);
      $('#nf-name').value = d.name; $('#nf-url').value = d.url; $('#nf-vendor').value = d.vendor;
    }));
    $('#add-feed').addEventListener('submit', async e => {
      e.preventDefault();
      const f = e.target, btn = $('button.primary', f);
      btn.disabled = true; msg(f, 'Testing feed…', true);
      try {
        const j = await api('/api/feeds', { name: $('#nf-name').value, url: $('#nf-url').value, vendor: $('#nf-vendor').value });
        msg(f, `Added — ${j.items} items readable. Latest: ${j.sample[0] || '—'}`, true);
        setTimeout(() => location.reload(), 1200);
      } catch (ex) { msg(f, ex.message); }
      btn.disabled = false;
    });
  }

  // feeds/products/advisories actions on the Sources page
  $$('[data-action]').forEach(b => b.addEventListener('click', async e => {
    e.stopPropagation();
    const { action, url } = b.dataset;
    if (action === 'delete' && !confirm('Delete this? Its history goes with it.')) return;
    const r = await fetch(url, { method: action === 'delete' ? 'DELETE' : 'POST' });
    if (r.ok) location.reload(); else alert((await r.json()).error || 'Failed');
  }));

  // ---------- scan polling ----------
  window.pollScan = function () {
    const t = setInterval(async () => {
      const r = await fetch('/api/scan-status');
      const j = await r.json();
      if (!j.running) { clearInterval(t); location.reload(); }
    }, 4000);
  };
  if ($('[data-poll-scan]')) pollScan();

  // ---------- chart sizes (the CSP forbids style="" in markup; CSSOM is allowed) ----------
  $$('[data-flex]').forEach(el => { el.style.flex = el.dataset.flex; });
  $$('[data-h]').forEach(el => { el.style.height = el.dataset.h + '%'; });

  // ---------- appearance: Auto / Light / Dark ----------
  const root = document.documentElement;
  const themeBtns = $$('[data-theme-set]');
  function applyTheme(t) {
    if (t === 'light' || t === 'dark') root.setAttribute('data-theme', t); else root.removeAttribute('data-theme');
    themeBtns.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.themeSet === (t || 'auto'))));
  }
  let saved = null;
  try { saved = localStorage.getItem('vunscan-theme'); } catch (e) { /* ignore */ }
  applyTheme(saved);
  themeBtns.forEach(b => b.addEventListener('click', () => {
    const t = b.dataset.themeSet;
    try { t === 'auto' ? localStorage.removeItem('vunscan-theme') : localStorage.setItem('vunscan-theme', t); } catch (e) { /* ignore */ }
    applyTheme(t);
  }));

  // ---------- show / hide the sidebar (HIG: people can hide it to give content the room); remembered ----------
  function setSidebar(hidden, fromKey) {
    const swap = () => {
      if (hidden) root.setAttribute('data-sidebar', 'hidden'); else root.removeAttribute('data-sidebar');
      $$('[data-toggle-sidebar]').forEach(b => b.setAttribute('aria-expanded', String(!hidden)));
      titleTruncated();
    };
    try { if (hidden) localStorage.setItem('vunscan-sidebar', 'hidden'); else localStorage.setItem('vunscan-sidebar', 'shown'); } catch (e) { /* ignore */ }
    // a quick crossfade instead of a jump (a dissolve, so it also suits Reduce Motion)
    if (document.startViewTransition) document.startViewTransition(swap); else swap();
    const target = hidden ? $('.side-show') : $('.side-toggle');
    if (target && (fromKey || document.activeElement?.matches('[data-toggle-sidebar]'))) setTimeout(() => target.focus(), 0);
  }
  $$('[data-toggle-sidebar]').forEach(b => {
    b.setAttribute('aria-expanded', String(!root.hasAttribute('data-sidebar')));
    b.addEventListener('click', () => setSidebar(!root.hasAttribute('data-sidebar')));
  });
  document.addEventListener('keydown', e => {   // Ctrl+Cmd+S on a Mac (the standard shortcut), Ctrl+Alt+S elsewhere
    if (e.key.toLowerCase() === 's' && e.ctrlKey && (e.metaKey || e.altKey) && !e.shiftKey) {
      e.preventDefault(); setSidebar(!root.hasAttribute('data-sidebar'), true);
    }
  });

  // ---------- truncated text gets its full value as a tooltip (whatever the data length) ----------
  const TRUNC = '.cell-sub, .ident, .trunc';
  function titleTruncated() {
    $$(TRUNC).forEach(el => {
      const cut = el.scrollWidth > el.clientWidth + 1;
      if (cut && !el.title) { el.title = el.textContent.trim(); el.dataset.autoTitle = '1'; }
      else if (!cut && el.dataset.autoTitle) { el.removeAttribute('title'); el.removeAttribute('data-auto-title'); }
    });
  }
  titleTruncated();
  let resizeTimer;
  addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(titleTruncated, 150); });

  // ---------- small behaviours (no inline handlers: the CSP forbids them) ----------
  document.addEventListener('click', e => {
    const t = e.target;
    const open = t.closest('[data-open-dialog]');
    if (open) return document.getElementById(open.dataset.openDialog).showModal();
    if (t.closest('[data-close-dialog]')) return t.closest('dialog').close();
    if (t.closest('[data-stop]')) return;
    const tog = t.closest('[data-toggle-next]');
    if (tog) { tog.nextElementSibling.hidden = !tog.nextElementSibling.hidden; return; }
    const row = t.closest('[data-href]');
    if (row && !t.closest('a, button, input, select')) location.href = row.dataset.href;
  });
  document.addEventListener('change', e => { if (e.target.matches('[data-autosubmit]')) e.target.form.submit(); });
  document.addEventListener('submit', e => {
    const f = e.target;
    if (f.dataset.confirm && !confirm(f.dataset.confirm)) e.preventDefault();
  });
})();
