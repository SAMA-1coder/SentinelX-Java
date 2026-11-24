(function () {
  const $ = id => document.getElementById(id);
  const st = { page: 0 };

  async function load() {
    $('state').innerHTML = SX.loading();
    try {
      const d = await SX.api('/api/audit?' + SX.qs({ q: $('q').value, action: $('action').value, page: st.page, size: 20 }));
      $('rows').innerHTML = d.items.map(a => '<tr><td class="muted">' + SX.time(a.createdAt) + '</td><td>' + SX.esc(a.username) + '</td><td><span class="badge sev-LOW">' + SX.esc(a.action) + '</span></td><td class="muted">' + SX.esc(a.details) + '</td><td class="mono">' + SX.esc(a.ipAddress || '-') + '</td></tr>').join('');
      $('state').innerHTML = d.items.length ? '' : SX.empty('No audit entries match.', '&#9783;');
      SX.pager($('pager'), d, p => { st.page = p; load(); });
    } catch (e) { $('state').innerHTML = SX.empty(e.message, '!'); }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    try { SX.fillSelect($('action'), await SX.api('/api/audit/actions'), 'All actions'); } catch (e) { /* non fatal */ }
    const reload = () => { st.page = 0; load(); };
    $('q').oninput = SX.debounce(reload); $('action').onchange = reload;
    load();
  });
})();
