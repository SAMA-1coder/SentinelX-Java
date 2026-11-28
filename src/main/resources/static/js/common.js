/* SentinelX shared helpers */
(function () {
  const meta = n => (document.querySelector('meta[name="' + n + '"]') || {}).content;

  window.SX = {
    csrf() { return { header: meta('_csrf_header'), token: meta('_csrf') }; },
    refreshMs() { return Math.max(2, parseInt(meta('refresh-seconds') || '5', 10)) * 1000; },

    esc(v) {
      return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    },

    /** JSON fetch with CSRF; throws Error(message) with the API's friendly message. */
    async api(url, opts) {
      opts = opts || {};
      const method = (opts.method || 'GET').toUpperCase();
      const headers = { 'Accept': 'application/json' };
      if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
      if (method !== 'GET') { const c = SX.csrf(); headers[c.header] = c.token; }
      const res = await fetch(url, { method, headers, credentials: 'same-origin', body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
      if (res.status === 401) { window.location.href = '/login'; throw new Error('Session expired'); }
      let data = null;
      try { data = await res.json(); } catch (e) { /* no body */ }
      if (!res.ok) {
        const msg = res.status === 403 ? 'You do not have permission to do that.' : (data && data.error) || ('Request failed (' + res.status + ')');
        throw new Error(msg);
      }
      return data;
    },

    toast(msg, type) {
      const box = document.getElementById('toasts'); if (!box) return;
      const t = document.createElement('div'); t.className = 'toast' + (type === 'error' ? ' error' : ''); t.textContent = msg;
      box.appendChild(t); setTimeout(() => t.remove(), 4200);
    },

    openModal(html) {
      document.getElementById('modal').innerHTML = html;
      document.getElementById('modalBg').classList.add('open');
    },
    closeModal() { document.getElementById('modalBg').classList.remove('open'); },

    time(v) {
      if (!v) return '-';
      const d = new Date(v); if (isNaN(d)) return SX.esc(v);
      return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    },
    sev(s) { return s ? '<span class="badge sev-' + SX.esc(s) + '">' + SX.esc(s) + '</span>' : '-'; },
    origin(sim) { return sim ? '<span class="badge sim">SIM</span>' : '<span class="badge live">LIVE</span>'; },
    status(s) { return s ? '<span class="badge st-' + SX.esc(s) + '">' + SX.esc(s) + '</span>' : '-'; },
    loading() { return '<div class="loading"><div class="spinner"></div></div>'; },
    empty(msg, icon) { return '<div class="empty"><div class="big">' + (icon || '&#9711;') + '</div>' + SX.esc(msg) + '</div>'; },
    debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms || 300); }; },
    qs(params) {
      const p = new URLSearchParams();
      Object.entries(params).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== '') p.set(k, v); });
      return p.toString();
    },
    pager(el, data, onPage) {
      const from = data.totalElements === 0 ? 0 : data.page * data.size + 1;
      const to = Math.min((data.page + 1) * data.size, data.totalElements);
      el.innerHTML = '<span>Showing ' + from + '-' + to + ' of ' + data.totalElements + '</span><span class="row">' +
        '<button class="btn sm" id="pgPrev" ' + (data.page <= 0 ? 'disabled' : '') + '>Prev</button>' +
        '<span>Page ' + (data.page + 1) + ' / ' + Math.max(data.totalPages, 1) + '</span>' +
        '<button class="btn sm" id="pgNext" ' + (data.page + 1 >= data.totalPages ? 'disabled' : '') + '>Next</button></span>';
      el.querySelector('#pgPrev').onclick = () => onPage(data.page - 1);
      el.querySelector('#pgNext').onclick = () => onPage(data.page + 1);
    },
    fillSelect(sel, values, allLabel) {
      sel.innerHTML = '<option value="">' + allLabel + '</option>' + values.map(v => '<option value="' + SX.esc(v) + '">' + SX.esc(v) + '</option>').join('');
    },
    chartColors: ['#FF263F', '#FF7A3D', '#FFB347', '#5AA9FF', '#00D69B', '#B5122B', '#9B8CFF', '#929292'],
    chartDefaults() {
      if (!window.Chart) return false;
      Chart.defaults.color = '#929292'; Chart.defaults.borderColor = 'rgba(48,32,39,.6)';
      Chart.defaults.font.family = 'Segoe UI, system-ui, sans-serif';
      return true;
    }
  };

  document.addEventListener('DOMContentLoaded', () => {
    const t = document.body.getAttribute('data-theme');
    if (t) document.documentElement.setAttribute('data-theme', t);
    const mb = document.getElementById('menuBtn');
    if (mb) mb.onclick = () => document.querySelector('.sidebar').classList.toggle('open');
    const bg = document.getElementById('modalBg');
    if (bg) bg.addEventListener('click', e => { if (e.target === bg) SX.closeModal(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') SX.closeModal(); });
  });
})();
