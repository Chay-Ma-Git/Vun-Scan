/* VunScan UI behaviour - vanilla JS, no dependencies. */
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  // Local calendar date (YYYY-MM-DD). toISOString() is UTC: near midnight it is the wrong day.
  const ymd = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const daysFromNow = n => { const d = new Date(); d.setDate(d.getDate() + n); return ymd(d); };
  // Storage can be switched off by policy; nothing here may stop the rest of the script.
  const store = {
    get: k => { try { return sessionStorage.getItem(k); } catch (e) { return null; } },
    put: (k, v) => { try { sessionStorage.setItem(k, v); } catch (e) { /* not kept: fine */ } },
    drop: k => { try { sessionStorage.removeItem(k); } catch (e) { /* fine */ } },
  };
  const keyOf = e => (e.key || '').toLowerCase();   // autofill sends keydown events without a key
  // Rules the server enforces, passed in by the page (statuses.py): never a second copy here.
  const RULES = (() => { try { return JSON.parse($('#rules-data').textContent); } catch (e) { return { needs_note: [] }; } })();

  // durations on scan page
  $$('.dur').forEach(el => {
    if (!el.dataset.b) { el.textContent = '…'; return; }
    const s = Math.round((new Date(el.dataset.b) - new Date(el.dataset.a)) / 1000);   // round first: never "1 min 60 s"
    el.textContent = s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
  });

  // filters auto-submit
  // A mouse choice applies at once. With the keyboard, arrow keys only move through the options (a
  // closed <select> fires 'change' on every arrow press): the choice applies on Enter or on leaving the
  // field, so people can browse the list (WCAG 3.2.2). Focus comes back to the same control afterwards.
  const ff = $('#filter-form');
  if (ff) {
    const go = el => { store.put('vunscan-filter-focus', el.name); ff.submit(); };
    $$('input[type=checkbox]', ff).forEach(el => el.addEventListener('change', () => go(el)));
    $$('select', ff).forEach(el => {
      let byKey = false, pending = false;
      el.addEventListener('keydown', e => {
        if (e.key === 'Enter') { e.preventDefault(); if (pending) go(el); return; }
        if (e.key !== 'Tab') byKey = true;
      });
      el.addEventListener('pointerdown', () => { byKey = false; });
      el.addEventListener('change', () => { if (byKey) { pending = true; byKey = false; } else go(el); });
      el.addEventListener('blur', () => { if (pending) go(el); });
    });
    const back = store.get('vunscan-filter-focus');
    if (back) { store.drop('vunscan-filter-focus'); const el = ff.elements[back]; if (el && el.focus) el.focus(); }
  }

  // ---------- finding page ----------
  // Old links (/findings#f12) used to open a side panel; send them to the finding's own page.
  const old = location.pathname === '/findings' && location.hash.match(/^#f(\d+)$/);
  if (old) location.replace(`/findings/${old[1]}`);
  // /scans#scan-12 (from the "last scan failed" banner) opens that scan's log.
  const scanRow = location.pathname === '/scans' && location.hash.match(/^#scan-(\d+)$/) && document.getElementById(location.hash.slice(1));
  if (scanRow && scanRow.nextElementSibling) {
    scanRow.nextElementSibling.hidden = false;
    $$('[aria-expanded]', scanRow).forEach(b => b.setAttribute('aria-expanded', 'true'));
  }

  // JSON request that always ends in a readable message (also for a plain-text 403, or the server being down).
  async function api(url, body, method = 'POST') {
    let r;
    try {
      r = await fetch(url, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
    } catch (e) { throw new Error('Could not reach VunScan. Check your connection and try again.'); }
    const text = await r.text().catch(() => '');
    let j = {};
    try { j = text ? JSON.parse(text) : {}; } catch (e) { j = { error: text.slice(0, 300) }; }   // a plain-text 403
    if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname + location.search); throw new Error('Signed out'); }
    if (!r.ok) throw new Error(j.error || j.detail || `Request failed (${r.status})`);
    return j;
  }
  // Disable a button while its request runs, so a double click cannot submit twice. It stays disabled
  // on success (the page reloads or moves on); only a failure (fn returns false) gives it back.
  async function busy(btn, fn) {
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    let ok = false;
    try { const out = await fn(); ok = out !== false; return out; } finally { if (btn && !ok) btn.disabled = false; }
  }
  const postStatus = payload => api('/api/findings/status', payload);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  (function wireStatusForm() {
    const f = $('#status-form');
    if (!f) return;
    const ok = $('#status-ok', f);
    if (store.get('vunscan-saved') === f.dataset.id) { ok.hidden = false; store.drop('vunscan-saved'); }
    const until = $('#until-field', f);
    const NEEDS_WHY = RULES.needs_note;
    // Say up front what each choice needs, and let the browser check it, instead of one server error at a time.
    const sync = () => {
      const st = f.status.value, accept = st === 'risk_accepted';
      until.hidden = !accept;
      f.accepted_until.required = accept;
      f.accepted_until.min = daysFromNow(1); f.accepted_until.max = daysFromNow(365);
      $('#note-need', f).textContent = NEEDS_WHY.includes(st) ? '(required)' : '(optional)';
    };
    $$('input[name=status]', f).forEach(i => i.addEventListener('change', sync));
    sync();
    if (!f.accepted_until.value || f.accepted_until.value <= ymd(new Date())) {   // empty, or left over from an expired acceptance
      f.accepted_until.value = daysFromNow(90);
    }
    // Leaving with unsaved changes asks first (the browser's own prompt).
    let dirty = false;
    f.addEventListener('input', () => { dirty = true; });
    f.addEventListener('change', () => { dirty = true; });
    window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#status-error', f);
      err.hidden = true;
      if (NEEDS_WHY.includes(f.status.value) && !f.note.value.trim()) {
        err.textContent = 'Add a short note explaining why.'; err.hidden = false; f.note.focus(); return;
      }
      const all = f.apply_all;
      const base = { status: f.status.value, note: f.note.value };
      if (f.status.value === 'risk_accepted') base.accepted_until = f.accepted_until.value;
      await busy($('button[type=submit], button:not([type])', f), async () => {
        try {
          // Owner and ticket belong to this finding only; the other asset groups keep theirs.
          await postStatus({ ...base, ids: [f.dataset.id], owner: f.owner.value, ticket: f.ticket.value });
          if (all && all.checked) await postStatus({ ...base, ids: all.value.split(',') });
          store.put('vunscan-saved', f.dataset.id);
          dirty = false;
          location.reload();
        } catch (ex) { err.textContent = ex.message; err.hidden = false; return false; }
      });
    });
  })();

  // ---------- bulk select ----------
  const bulk = $('#bulk');
  if (bulk) {
    const boxes = $$('.row-check');
    const selAll = $('#sel-all');
    const upd = () => {
      const n = boxes.filter(b => b.checked).length;
      $('#bulk-n').textContent = `${n} selected`;
      bulk.classList.toggle('on', n > 0);
      boxes.forEach(b => b.closest('tr').classList.toggle('sel', b.checked));
      if (selAll) { selAll.checked = n > 0 && n === boxes.length; selAll.indeterminate = n > 0 && n < boxes.length; }
    };
    boxes.forEach(b => b.addEventListener('change', upd));
    upd();                                         // the browser may have restored ticks (Back button)
    window.addEventListener('pageshow', upd);
    if (selAll) selAll.addEventListener('change', e => { boxes.forEach(b => (b.checked = e.target.checked)); upd(); });
    $('#bulk-clear').addEventListener('click', () => { boxes.forEach(b => (b.checked = false)); if (selAll) selAll.checked = false; upd(); });
    const why = $('#bulk-why'), until = $('#bulk-until'), note = $('#bulk-note'), err = $('#bulk-why-err');
    const done = $('#bulk-done'), doneMsg = store.get('vunscan-bulk-done');
    if (done && doneMsg) { done.textContent = doneMsg; done.hidden = false; store.drop('vunscan-bulk-done'); }
    // Every bulk change is confirmed in a dialog that says what will happen, and the result is reported
    // after the reload. Errors stay in the dialog, next to what needs fixing.
    $('#bulk-status').addEventListener('change', () => { $('#bulk-go').disabled = !$('#bulk-status').value; });
    $('#bulk-go').addEventListener('click', () => {
      const ids = boxes.filter(b => b.checked).map(b => b.value);
      if (!ids.length || !$('#bulk-status').value) return;
      const sel = $('#bulk-status'), status = sel.value, label = sel.selectedOptions[0].textContent;
      const what = ids.length === 1 ? '1 finding' : `${ids.length} findings`;
      const needsWhy = RULES.needs_note.includes(status);
      $('#bulk-why-n').textContent = what;
      $('#bulk-why-status').textContent = label;
      const accept = status === 'risk_accepted';
      $('#bulk-until-field').hidden = !accept;
      until.required = accept;
      until.min = daysFromNow(1); until.max = daysFromNow(365);
      if (accept && !until.value) until.value = daysFromNow(90);
      $('#bulk-note-need').textContent = needsWhy ? '(required)' : '(optional)';
      err.hidden = true;
      why.showModal();
      note.focus();
      $('#bulk-why-form').onsubmit = async e => {
        e.preventDefault();
        if (needsWhy && !note.value.trim()) { err.textContent = 'Add a short note explaining why.'; err.hidden = false; note.focus(); return; }
        await busy($('#bulk-why-go'), async () => {
          try {
            await postStatus({ ids, status, note: note.value.trim(), ...(accept ? { accepted_until: until.value } : {}) });
            store.put('vunscan-bulk-done', `${what[0].toUpperCase() + what.slice(1)} set to “${label}”.`);
            location.reload();
          } catch (ex) { err.textContent = ex.message; err.hidden = false; return false; }
        });
      };
    });
  }

  // ---------- asset form ----------
  const formErr = $('#form-error'); if (formErr) formErr.focus();   // a rejected save: read out what to fix
  const af = $('#asset-form');
  const presetsEl = $('#presets-data');
  const PRESETS = presetsEl ? JSON.parse(presetsEl.textContent) : {};
  if (af) {
    const box = $('#idents'), hidden = $('#identifiers');
    const parts = { o: 'OS / firmware', a: 'Application', h: 'Hardware' };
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
        <button type="button" class="btn ghost icon plain" aria-label="Remove identifier" title="Remove"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button>`;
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

    const pf = $('#preset-filter');
    // Enter in the filter box filters; it used to submit (and save) the whole form.
    if (pf) pf.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });
    if (pf) pf.addEventListener('input', () => {
      const t = pf.value.trim().toLowerCase();
      let any = false;
      $$('#presets [data-preset]').forEach(el => { el.hidden = !!t && !el.dataset.find.includes(t); any = any || !el.hidden; });
      $$('#presets [data-group]').forEach(h => {          // a heading stays while any tile under it does
        let n = h.nextElementSibling, show = false;
        while (n && n.matches('[data-preset]')) { show = show || !n.hidden; n = n.nextElementSibling; }
        h.hidden = !show;
      });
      $('#preset-none').hidden = any;
    });
    $$('[data-preset]').forEach(b => b.addEventListener('click', () => {
      const p = PRESETS[b.dataset.preset];
      // On an existing group, a product change replaces what it is checked against: ask first.
      const have = $$('.ident-row', box).filter(r => (r.children[1].value || '').trim()).length;
      if (af.action.match(/\/assets\/\d+$/) && have && $('#preset').value !== p.key
          && !confirm(`Change this group's product to “${p.label}”? What VunScan checks it against is replaced.`)) return;
      $$('[data-preset]').forEach(x => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      $('#preset').value = p.key;
      af.category.value = p.category;
      const was = PRESETS[$('#preset').dataset.was || ''];
      if (!af.vendor.value || (was && af.vendor.value === was.vendor)) af.vendor.value = p.vendor;
      $('#version-hint').textContent = p.version_hint || 'As the device or app shows it, e.g. 6.0.17';
      const usesUpdate = (p.identifiers || []).some(i => i.includes('#{u}'));
      $('#update-field').hidden = !usesUpdate && !af.version_update.value;
      $('#update-label').textContent = p.update_label || 'Update / patch level';
      box.innerHTML = '';
      const model = af.model.value.toLowerCase();
      let hw = '';
      for (const [pat, name] of Object.entries(p.hw || {})) if (new RegExp(pat).test(model)) { hw = name; break; }
      const ids = p.identifiers.filter(t => !t.includes('{hw}') || hw).map(t =>
        t.replace('{hw}', hw).replace('@{v}', '').replace('#{u}', ''));
      (ids.length ? ids : ['']).forEach(v => addRow(v));
      if (!af.keywords.value || was) af.keywords.value = p.keywords.join(', ');   // replaced, as the confirm said
      $('#preset').dataset.was = p.key;
    }));

    $('#cpe-go').onclick = async () => {
      const q = $('#cpe-q').value.trim();
      const out = $('#cpe-results');
      if (!q) return;
      out.innerHTML = '<p class="muted small">Searching NVD…</p>';
      let j;
      try { j = await api(`/api/cpe-search?q=${encodeURIComponent(q)}`, null, 'GET'); }
      catch (ex) { out.innerHTML = `<div class="banner warn">${esc(ex.message)}</div>`; return; }
      if (!j.results.length) { out.innerHTML = '<p class="muted small">NVD has no product by that name. Try the vendor\'s own product name, with fewer words.</p>'; return; }
      out.innerHTML = '<div class="cpe-results">' + j.results.map(x =>
        `<button type="button" data-k="${esc(x.key)}"><span>${esc(x.name)}</span><div class="small muted">${esc(x.kind)} · <span class="mono">${esc(x.key)}</span></div></button>`).join('') + '</div>';
      $$('button', out).forEach(b => b.onclick = () => { addRow(b.dataset.k); out.innerHTML = ''; });
    };
    $('#cpe-q').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); $('#cpe-go').click(); } });
  }


  // ---------- Add sheet (asset / product type / feed) ----------
  const sheet = $('#add-sheet');
  if (sheet) {
    const msg = (form, text, ok) => { const m = $('[data-msg]', form); m.className = ok ? 'ok-msg' : 'err-msg'; m.textContent = text || ''; };
    function tab(name, focusField = true) {
      $$('[data-tab]', sheet).forEach(b => { b.setAttribute('aria-selected', b.dataset.tab === name); b.tabIndex = b.dataset.tab === name ? 0 : -1; });
      $$('.tab-pane', sheet).forEach(p => (p.hidden = p.dataset.pane !== name));
      const first = $(`[data-pane=${name}] input`, sheet);
      if (first && focusField) setTimeout(() => first.focus(), 30);
    }
    $$('[data-tab]', sheet).forEach(b => b.addEventListener('click', () => tab(b.dataset.tab)));
    // Tabs: one Tab stop; the arrow keys move between them (WAI-ARIA tabs pattern).
    $$('[data-tab]', sheet).forEach(b => b.addEventListener('keydown', e => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
      const all = $$('[data-tab]', sheet), i = all.indexOf(b);
      const j = e.key === 'Home' ? 0 : e.key === 'End' ? all.length - 1 : (i + (e.key === 'ArrowRight' ? 1 : -1) + all.length) % all.length;
      e.preventDefault(); tab(all[j].dataset.tab, false); all[j].focus();
    }));
    // A message about an earlier try goes away as soon as the person changes something.
    $$('.tab-pane', sheet).forEach(f => f.addEventListener('input', () => { const m = $('[data-msg]', f); if (m && m.className === 'err-msg') m.textContent = ''; }));
    $$('[data-close-sheet]', sheet).forEach(b => b.addEventListener('click', () => sheet.close()));
    // Close on a click on the backdrop only: the press must start AND end outside the window. A text
    // selection that starts in a field and is released outside the window fires a click on the dialog
    // too, and closing then threw away what the person was typing.
    const outside = e => { const r = sheet.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom; };
    let downOutside = false;
    sheet.addEventListener('pointerdown', e => { downOutside = e.target === sheet && outside(e); });
    sheet.addEventListener('click', e => { if (downOutside && e.target === sheet && outside(e)) sheet.close(); downOutside = false; });

    let catalog = [], added = false;
    async function open(which = 'asset') {
      if (!sheet.open) sheet.showModal();
      tab(which, false);
      setTimeout(() => (which === 'asset' && !$('#asset-step2').hidden ? $('#qa-version') : $(`[data-pane=${which}] input:not([type=hidden])`, sheet)).focus(), 30);
      try { catalog = (await api('/api/catalog', null, 'GET')).products; }
      catch (ex) { list.innerHTML = `<div class="empty compact">${esc(ex.message)}</div>`; return; }
      renderProducts();
    }
    $$('[data-open-add]').forEach(b => b.addEventListener('click', e => { e.preventDefault(); open(b.dataset.openAdd || 'asset'); }));
    // Ctrl+K opens the window (or brings focus back to its search). It never closes it: that would throw
    // away what is typed. Esc, Cancel and the X close it.
    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && keyOf(e) === 'k') {
        e.preventDefault();
        if (!sheet.open) open(); else ($('#asset-step1').hidden ? $('#qa-version') : q).focus();
      }
    });
    sheet.addEventListener('close', () => {
      if (added) return location.reload();   // show what was added
      if (picked && !$('#asset-step2').hidden) { picked = null; $('#asset-step1').hidden = false; $('#asset-step2').hidden = true; $('#qa-save').disabled = true; }
    });

    // ---- asset: 1. what is it?  2. which version? ----
    const q = $('#prod-q'), list = $('#prod-list'), nvdBox = $('#nvd-box'), nvdList = $('#nvd-list'), nvdGo = $('#nvd-go');
    let picked = null, cursor = 0;
    const words = t => t.toLowerCase().split(/[^a-z0-9.()-]+/).filter(w => w.length > 1);
    function score(p, t) {
      // Name, vendor and the product's own model patterns: not the category or NVD codes, so "unifi"
      // does not bring up "Unified Arrays" or "unified_computing_system".
      if (!t) return 1;
      // Whole words only ("pro" must not find "ProLiant"); a long word may be the start of one ("servicedesk").
      const hay = words(`${p.label} ${p.vendor} ${(p.names || []).join(' ')} ${(p.keywords || []).join(' ')}`);
      const ws = words(t);
      const hits = ws.filter(w => hay.some(h => h === w || (w.length >= 6 && h.startsWith(w)))).length;
      let pattern = false;
      try { pattern = !!(p.match && new RegExp(p.match, 'i').test(t)); } catch (e) { /* a stored pattern JS can't read */ }
      // Every typed word must fit, or the product's own model pattern must: one shared word like
      // "virtual" is not enough to offer a product (Enter would pick it instead of searching NVD).
      if (!pattern && hits < ws.length) return 0;
      return hits * 2 + (pattern ? 3 : 0);
    }
    function renderProducts() {
      const t = q.value.trim();
      const rows = catalog.map(p => [score(p, t), p]).filter(([n]) => n > 0).sort((a, b) => b[0] - a[0]).map(([, p]) => p);
      cursor = Math.min(cursor, Math.max(rows.length - 1, 0));
      list.innerHTML = rows.map((p, i) => `<button type="button" role="option" tabindex="-1" id="prod-opt-${i}" aria-selected="${i === cursor}" data-key="${esc(p.key)}" class="${i === cursor ? 'active' : ''}">
          <div><div class="t">${esc(p.label)}${p.builtin ? '' : ' <span class="badge accent">added by your team</span>'}</div>
          <div class="s">${esc(p.category)}${(p.names || []).length ? ' · checks ' + esc(p.names[0]) : ' · new reports that mention ' + esc((p.keywords || []).join(', '))}</div></div>
          <span class="chev">›</span></button>`).join('') || (t ? `<div class="empty compact">VunScan has no preset for “${esc(t)}” yet.</div>` : '');
      $$('button', list).forEach(b => b.addEventListener('click', () => pick(catalog.find(p => p.key === b.dataset.key))));
      q.setAttribute('aria-expanded', String(rows.length > 0));
      if (rows.length) q.setAttribute('aria-activedescendant', `prod-opt-${cursor}`); else q.removeAttribute('aria-activedescendant');
      const active = $('.active', list); if (active) active.scrollIntoView({ block: 'nearest' });
      nvdBox.hidden = t.length < 2;
      nvdGo.textContent = `Search NVD for “${t}”`;
      if (nvdList.dataset.q !== t) nvdList.innerHTML = '';
    }
    q.addEventListener('input', () => { cursor = 0; renderProducts(); });
    q.addEventListener('keydown', e => {
      const btns = $$('button', list);
      if (e.key === 'ArrowDown') { cursor = Math.min(cursor + 1, btns.length - 1); renderProducts(); e.preventDefault(); }
      if (e.key === 'ArrowUp') { cursor = Math.max(cursor - 1, 0); renderProducts(); e.preventDefault(); }
      if (e.key === 'Enter') { e.preventDefault(); if (btns[cursor]) btns[cursor].click(); else if (!nvdBox.hidden) nvdGo.click(); }
    });
    nvdGo.addEventListener('click', async () => {
      const t = q.value.trim();
      nvdList.dataset.q = t;
      nvdList.innerHTML = '<div class="empty compact">Searching NVD…</div>';
      let j;
      try { j = await api(`/api/cpe-search?q=${encodeURIComponent(t)}`, null, 'GET'); }
      catch (ex) { nvdList.innerHTML = `<div class="banner warn">${esc(ex.message)}</div>`; return; }
      // Results whose name contains what was typed come first; the rest are listed after, marked as such.
      const ws = words(t);
      // Software (operating systems, applications) before hardware models: vulnerabilities are filed against
      // the software a box runs (a FortiGate's FortiOS), so a hardware model alone finds very little.
      const ranked = j.results.map(x => [ws.filter(w => x.name.toLowerCase().includes(w)).length * 2 + (x.key[0] === 'h' ? 0 : 1), x])
        .sort((a, b) => b[0] - a[0]);
      const best = ranked.length ? ranked[0][0] : 0;
      nvdList.innerHTML = ranked.map(([n, x], i) => `${i && n < best && ranked[i - 1][0] === best ? '<div class="small muted mt-2 mb-1">Less likely:</div>' : ''}
        <button type="button" data-i="${j.results.indexOf(x)}"><div><div class="t">${esc(x.name)}</div>
        <div class="s">${esc(x.kind)} · NVD lists it as “${esc(x.title)}”</div></div><span class="chev">›</span></button>`).join('')
        || `<div class="empty compact">NVD has no product called “${esc(t)}”. Try the vendor's own product name, with fewer words.</div>`;
      $$('[data-i]', nvdList).forEach(b => b.addEventListener('click', () => {
        const x = j.results[+b.dataset.i];
        // A product your team already created from this NVD entry is reused, not created twice.
        const known = catalog.find(p => (p.identifiers || []).some(i => i.split('@')[0] === x.key));
        if (known) return pick(known);
        const product = x.name.toLowerCase().startsWith(x.vendor.toLowerCase() + ' ') ? x.name.slice(x.vendor.length + 1) : x.name;
        pick({ nvd: true, key: x.key, label: x.name, vendor: x.vendor, identifiers: [x.key], names: [x.name],
               keywords: [product], category: '', version_hint: '', uses_update: false });
      }));
    });
    async function proof(p) {
      // Evidence that this is the right product: how many vulnerabilities NVD lists for it.
      const out = $('#picked-proof'), key = (p.identifiers || [])[0];
      out.className = 'small mb-3'; out.textContent = '';
      if (!key) { out.textContent = `No NVD product: VunScan watches for new reports that mention ${(p.keywords || []).join(', ')}.`; return; }
      if (key[0] === 'h') {
        out.className = 'small mb-3 fix-no_fix';
        out.textContent = 'This is a hardware model. Vulnerabilities are listed against the software it runs, so VunScan finds very little with this alone. Press Change and search for its software instead (for example FortiOS for a FortiGate).';
        return;
      }
      out.textContent = 'Checking NVD…';
      try {
        const j = await api(`/api/cpe-check?key=${encodeURIComponent(key.split('@')[0].split('#')[0])}`, null, 'GET');
        if (picked !== p) return;
        if (j.cves) { out.className = 'small mb-3 fix-released'; out.textContent = `✓ NVD lists ${j.cves} vulnerabilit${j.cves === 1 ? 'y' : 'ies'} for ${j.name}, so this is a product it tracks.`; }
        else { out.className = 'small mb-3 fix-no_fix'; out.textContent = `NVD lists no vulnerabilities for ${j.name} yet. If you expected some, press Change and pick another.`; }
      } catch (ex) { if (picked === p) out.textContent = ''; }   // offline or NVD busy: say nothing rather than guess
    }
    function pick(p) {
      picked = p;
      $('#asset-step1').hidden = true; $('#asset-step2').hidden = false;
      $('#picked-label').textContent = p.label;
      const nm = p.names || [];   // several are usually one product under names NVD used over the years
      $('#picked-ids').textContent = nm.length ? `Checks ${nm[0]}${nm.length > 1 ? ` (+${nm.length - 1} older name${nm.length > 2 ? 's' : ''})` : ''}`
        : `Watches new reports that mention ${(p.keywords || []).join(', ')}`;
      $('#qa-hint').textContent = p.version_hint || 'As the device or app shows it, e.g. 6.0.17';
      $('#qa-update-field').hidden = !p.uses_update;
      $('#qa-update-label').textContent = p.update_label || 'Update';
      $('#qa-update').value = '';
      $('#qa-cat').value = p.category || '';
      $('#qa-name').placeholder = p.label;
      const hw = (p.identifiers || []).some(i => i.includes('{hw}'));
      $('#qa-model-hint').textContent = hw ? 'The exact model decides which advisories apply, e.g. MDS 9132T.' : '';
      $('#qa-save').disabled = false;
      proof(p);
      setTimeout(() => $('#qa-version').focus(), 20);
    }
    const toStep1 = () => { picked = null; $('#asset-step1').hidden = false; $('#asset-step2').hidden = true; $('#qa-save').disabled = true; q.focus(); };
    $('#change-prod').onclick = toStep1;
    $('#qa-again').onclick = () => {
      $('#add-asset').reset(); msg($('#add-asset'), ''); $('#qa-again').hidden = true; $('#qa-save').hidden = false;
      q.value = ''; renderProducts(); toStep1();
    };
    $('#add-asset').addEventListener('submit', async e => {
      e.preventDefault();
      if (!$('#qa-again').hidden) return;   // already added: Enter in a field must not add it again
      const f = e.target;
      await busy($('#qa-save'), async () => { try {
        let key = picked.key;
        if (picked.nvd) {   // picked from NVD: VunScan learns the product first, then adds the asset
          const j = await api('/api/products', { label: picked.label, category: f.category.value, vendor: picked.vendor,
            identifiers: picked.identifiers, keywords: picked.keywords, match: '' });
          key = j.key;
          catalog = (await api('/api/catalog', null, 'GET')).products;
          picked = catalog.find(p => p.key === key) || picked;   // it exists now: a retry must not create it again
        }
        await api('/api/assets/quick', { product: key, name: f.name.value, model: f.model.value, version: f.version.value,
          version_update: picked.uses_update ? f.version_update.value : '', quantity: f.quantity.value, location: f.location.value,
          category: f.category.value });
        added = true;
        msg(f, `Added ${f.name.value || picked.label}. It is checked on the next scan, or press Scan Now.`, true);
        $('#qa-save').hidden = true; $('#qa-again').hidden = false; $('#qa-again').focus();
        return false;
      } catch (ex) { msg(f, ex.message); return false; } });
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
    // Enter in the identifier box adds it (it used to submit the whole half-filled form).
    $('#np-manual').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); $('#np-add-manual').click(); } });
    $('#np-search').onclick = async () => {
      const box = $('#np-results'), form = $('#add-product');
      const term = $('#np-q').value.trim() || $('#np-label').value.trim();
      if (!term) return;
      box.hidden = false; box.innerHTML = '<div class="empty compact">Searching NVD…</div>';
      try {
        const j = await api(`/api/cpe-search?q=${encodeURIComponent(term)}`, null, 'GET');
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
      await busy($('button.primary', f), async () => { try {
        const j = await api('/api/products', { label: $('#np-label').value, category: $('#np-cat').value, identifiers: [...chosen],
          keywords: $('#np-kw').value.split(','), match: $('#np-match').value, version_hint: $('#np-hint').value,
          vendor: ([...chosen][0] || '').split(':')[1] || '' });
        catalog = (await api('/api/catalog', null, 'GET')).products;
        chosen.clear(); chips(); f.reset();
        tab('asset'); pick(catalog.find(p => p.key === j.key));
        return false;                    // the form stays open for the next one: give the button back
      } catch (ex) { msg(f, ex.message); return false; } });
    });

    // feed
    $$('[data-feed]', sheet).forEach(b => b.addEventListener('click', () => {
      const d = JSON.parse(b.dataset.feed);
      $('#nf-name').value = d.name; $('#nf-url').value = d.url; $('#nf-vendor').value = d.vendor;
    }));
    const feedForm = $('#add-feed');              // admins only
    if (feedForm) feedForm.addEventListener('submit', async e => {
      e.preventDefault();
      const f = e.target;
      await busy($('button.primary', f), async () => {
        msg(f, 'Testing feed…', true);
        try {
          const j = await api('/api/feeds', { name: $('#nf-name').value, url: $('#nf-url').value, vendor: $('#nf-vendor').value });
          msg(f, `Added — ${j.items} items readable. Latest: ${j.sample[0] || '—'}`, true);
          setTimeout(() => location.reload(), 1200);
        } catch (ex) { msg(f, ex.message); return false; }
      });
    });
  }

  // feeds/products/advisories actions on the Sources page
  $$('[data-action]').forEach(b => b.addEventListener('click', async e => {
    e.stopPropagation();
    const { action, url } = b.dataset;
    if (action === 'delete' && !confirm(b.dataset.confirmText || 'Delete this? Its history goes with it.')) return;
    await busy(b, async () => {
      try { await api(url, null, action === 'delete' ? 'DELETE' : 'POST'); location.reload(); } catch (ex) { alert(ex.message); return false; }
    });
  }));

  // ---------- scan polling ----------
  const POLL_MS = 4000;
  // Never reload under an open window or a half-filled form: wait until the window is closed.
  function reloadWhenIdle() {
    const busyNow = () => document.querySelector('dialog[open]');
    if (!busyNow()) return location.reload();
    const banner = $('#running-banner');
    if (banner) banner.textContent = 'The scan finished. This page refreshes when you close the open window.';
    const t = setInterval(() => { if (!busyNow()) { clearInterval(t); location.reload(); } }, 500);
  }
  function pollScan() {
    let misses = 0;
    const t = setInterval(async () => {
      try {
        const j = await api('/api/scan-status', null, 'GET');
        misses = 0;
        if (!j.running) { clearInterval(t); reloadWhenIdle(); }
      } catch (e) {
        if (++misses < 5) return;          // a missed poll is retried on the next tick...
        clearInterval(t);                  // ...but not forever
        const banner = $('#running-banner');
        if (banner) banner.textContent = 'VunScan stopped answering while the scan ran. Reload this page in a minute to see the result.';
      }
    }, POLL_MS);
  }
  if ($('[data-poll-scan]')) pollScan();

  // ---------- chart sizes (the CSP forbids style="" in markup; CSSOM is allowed) ----------
  $$('[data-flex]').forEach(el => { el.style.flex = el.dataset.flex; });
  $$('[data-w]').forEach(el => { el.style.width = el.dataset.w + '%'; });   // bar length = this count against the largest
  $$('[data-h]').forEach(el => { el.style.height = el.dataset.h + '%'; });

  const root = document.documentElement;

  // ---------- shortcut hints: written for Windows in the markup, shown with Mac symbols on a Mac ----------
  if (/Mac|iPhone|iPad/.test(navigator.platform)) {
    $$('[data-shortcut]').forEach(el => {
      if (el.title) el.title = el.title.replace('Ctrl+Alt+S', '⌃⌘S');
      else el.textContent = el.textContent.replace('Ctrl K', '⌘K');
    });
  }

  // ---------- /assets?import=1 (from the Overview's first-run steps) opens the import dialog ----------
  if (new URLSearchParams(location.search).has('import')) { const d = document.getElementById('import'); if (d) d.showModal(); }

  // ---------- show / hide the sidebar (HIG: people can hide it to give content the room); remembered ----------
  function setSidebar(hidden, fromKey) {
    const swap = () => {
      if (hidden) root.setAttribute('data-sidebar', 'hidden'); else root.removeAttribute('data-sidebar');
      $$('[data-toggle-sidebar]').forEach(b => b.setAttribute('aria-expanded', String(!hidden)));
      titleTruncated();
    };
    try { if (hidden) localStorage.setItem('vunscan-sidebar', 'hidden'); else localStorage.setItem('vunscan-sidebar', 'shown'); } catch (e) { /* ignore */ }
    swap();
    const target = hidden ? $('.side-show') : $('.side-toggle');
    if (target && (fromKey || document.activeElement?.matches('[data-toggle-sidebar]'))) setTimeout(() => target.focus(), 0);
  }
  $$('[data-toggle-sidebar]').forEach(b => {
    b.setAttribute('aria-expanded', String(!root.hasAttribute('data-sidebar')));
    b.addEventListener('click', () => setSidebar(!root.hasAttribute('data-sidebar')));
  });
  const typing = el => el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));
  document.addEventListener('keydown', e => {   // Ctrl+Cmd+S on a Mac (the standard shortcut), Ctrl+Alt+S elsewhere
    // Not while typing: on AltGr keyboards Ctrl+Alt+S is a character (e.g. "ś" on Polish layouts).
    if (keyOf(e) === 's' && e.ctrlKey && (e.metaKey || e.altKey) && !e.shiftKey && !typing(e.target)) {
      e.preventDefault(); setSidebar(!root.hasAttribute('data-sidebar'), true);
    }
  });

  // ---------- truncated text gets its full value as a tooltip (whatever the data length) ----------
  const TRUNC = '.cell-sub, .trunc';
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
    if (tog) {
      const next = tog.nextElementSibling;
      next.hidden = !next.hidden;
      $$('[aria-expanded]', tog).forEach(b => b.setAttribute('aria-expanded', String(!next.hidden)));
      return;
    }
    const row = t.closest('[data-href]');
    if (row && !t.closest('a, button, input, select')) {
      if (e.ctrlKey || e.metaKey || e.shiftKey) window.open(row.dataset.href, '_blank', 'noopener');   // like a link
      else location.href = row.dataset.href;
    }
  });
  document.addEventListener('auxclick', e => {   // middle click on a row: new tab, as on a link
    const row = e.button === 1 && e.target.closest('[data-href]');
    if (row && !e.target.closest('a, button, input, select')) window.open(row.dataset.href, '_blank', 'noopener');
  });
  document.addEventListener('change', e => { if (e.target.matches('[data-autosubmit]')) e.target.form.submit(); });
  // Copy buttons (one-time passwords): copy, then say so on the button itself.
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-copy]');
    if (!b) return;
    const src = document.querySelector(b.dataset.copy);
    try { await navigator.clipboard.writeText(src.textContent.trim()); b.textContent = 'Copied'; }
    catch (ex) { getSelection().selectAllChildren(src); b.textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? 'Press ⌘C' : 'Press Ctrl+C'; }
  });
  // a viewer's locked form: example text in empty fields would read as data
  $$('fieldset:disabled [placeholder]').forEach(el => el.removeAttribute('placeholder'));
  document.addEventListener('submit', e => {
    const f = e.target;
    if (f.dataset.confirm && !confirm(f.dataset.confirm)) { e.preventDefault(); return; }
    // Plain forms (Scan Now, Import, Add Person, Reset...): one click, one request. Disabled after the
    // browser has collected the form, so the button's own name/value is still sent.
    const b = e.submitter;
    if (!e.defaultPrevented && b && f.method.toLowerCase() === 'post') {
      setTimeout(() => { b.disabled = true; b.dataset.sent = '1'; }, 0);
    }
  });
  // Back to a page kept in the browser's memory: its buttons work again.
  window.addEventListener('pageshow', () => $$('[data-sent]').forEach(b => { b.disabled = false; delete b.dataset.sent; }));
})();
