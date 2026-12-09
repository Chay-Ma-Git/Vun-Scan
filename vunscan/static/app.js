/* VunScan UI behaviour - vanilla JS, no dependencies. */
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];

  // theme
  const tt = $('#theme-toggle');
  if (tt) tt.addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme ||
      (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('vs-theme', next); } catch (e) {}
  });

  // durations on scan page
  $$('.dur').forEach(el => {
    if (!el.dataset.b) { el.textContent = '…'; return; }
    const s = (new Date(el.dataset.b) - new Date(el.dataset.a)) / 1000;
    el.textContent = s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  });

  // filters auto-submit
  const ff = $('#filter-form');
  if (ff) $$('select, input[type=checkbox]', ff).forEach(el => el.addEventListener('change', () => ff.submit()));

  // ---------- drawer ----------
  const drawer = $('#drawer'), scrim = $('#scrim'), content = $('#drawer-content');
  let lastFocus = null;
  async function openFinding(id) {
    if (!drawer) return;
    lastFocus = document.activeElement;
    const r = await fetch(`/findings/${id}`);
    content.innerHTML = await r.text();
    drawer.classList.add('on'); scrim.classList.add('on');
    history.replaceState(null, '', `#f${id}`);
    wireStatusForm();
    const closeBtn = $('[data-close]', content);
    if (closeBtn) closeBtn.focus();
  }
  function closeDrawer() {
    if (!drawer || !drawer.classList.contains('on')) return;
    drawer.classList.remove('on'); scrim.classList.remove('on');
    history.replaceState(null, '', location.pathname + location.search);
    if (lastFocus) lastFocus.focus();
  }
  document.addEventListener('click', e => {
    if (e.target.closest('[data-close]') || e.target === scrim) return closeDrawer();
    const row = e.target.closest('[data-finding]');
    if (row && !e.target.closest('a, input, button')) openFinding(row.dataset.finding);
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });
  const m = location.hash.match(/^#f(\d+)$/);
  if (m) openFinding(m[1]);

  async function postStatus(payload) {
    const r = await fetch('/api/findings/status', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || 'Could not save');
    return j;
  }

  function wireStatusForm() {
    const f = $('#status-form', content);
    if (!f) return;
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
        location.reload();
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    });
  }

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
      const p = window.PRESETS[b.dataset.preset];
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

  // ---------- scan polling ----------
  window.pollScan = function () {
    const t = setInterval(async () => {
      const r = await fetch('/api/scan-status');
      const j = await r.json();
      if (!j.running) { clearInterval(t); location.reload(); }
    }, 4000);
  };
})();
