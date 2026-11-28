(function () {
  const $ = id => document.getElementById(id);
  const st = { page: 0, sort: 'createdAt', dir: 'desc' };

  async function load() {
    $('state').innerHTML = SX.loading();
    try {
      const d = await SX.api('/api/events?' + SX.qs({ q: $('q').value, type: $('type').value, severity: $('severity').value, ip: $('ip').value, page: st.page, size: 15, sort: st.sort, dir: st.dir }));
      $('rows').innerHTML = d.items.map(e => '<tr class="click" data-id="' + e.id + '"><td class="muted">' + SX.time(e.createdAt) + '</td><td class="mono">' + SX.esc(e.eventType) +
        ' ' + SX.origin(e.simulated) + '</td><td>' + SX.sev(e.severity) + '</td><td class="mono">' + SX.esc(e.sourceIp) + '</td><td>' + SX.esc(e.username || '-') +
        '</td><td>' + SX.esc(e.country || '-') + '</td><td class="muted">' + SX.esc(e.description) + '</td></tr>').join('');
      $('state').innerHTML = d.items.length ? '' : SX.empty('No events match your filters.', '&#8801;');
      SX.pager($('pager'), d, p => { st.page = p; load(); });
      document.querySelectorAll('#rows tr').forEach(r => r.onclick = () => detail(r.dataset.id));
    } catch (e) { $('state').innerHTML = SX.empty(e.message, '!'); }
  }

  async function detail(id) {
    try {
      const e = await SX.api('/api/events/' + id);
      SX.openModal('<h3>Event #' + e.id + '<button class="x" onclick="SX.closeModal()" aria-label="Close">&times;</button></h3><dl class="kv">' +
        '<dt>Time</dt><dd>' + SX.time(e.createdAt) + '</dd><dt>Type</dt><dd class="mono">' + SX.esc(e.eventType) + '</dd><dt>Severity</dt><dd>' + SX.sev(e.severity) + '</dd>' +
        '<dt>Source IP</dt><dd class="mono">' + SX.esc(e.sourceIp) + '</dd><dt>User</dt><dd>' + SX.esc(e.username || '-') + '</dd><dt>Country</dt><dd>' + SX.esc(e.country || '-') + '</dd>' +
        '<dt>Origin</dt><dd>' + (e.simulated ? 'Simulated by SentinelX' : 'LIVE - real activity on a monitored website') + '</dd><dt>Description</dt><dd class="mono">' + SX.esc(e.description) + '</dd></dl>' +
        '<div class="row mt"><a class="btn sm" href="/threat-intel?ip=' + encodeURIComponent(e.sourceIp || '') + '">View IP context</a></div>');
    } catch (err) { SX.toast(err.message, 'error'); }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    try {
      const m = await SX.api('/api/events/meta');
      SX.fillSelect($('type'), m.types, 'All types'); SX.fillSelect($('severity'), m.severities, 'All severities');
      $('scenario').innerHTML = m.scenarios.map(s => '<option value="' + s + '">' + s.replace(/_/g, ' ').toLowerCase() + '</option>').join('');
    } catch (e) { SX.toast(e.message, 'error'); }
    const reload = () => { st.page = 0; load(); };
    $('q').oninput = SX.debounce(reload); $('ip').oninput = SX.debounce(reload); $('type').onchange = reload; $('severity').onchange = reload;
    document.querySelectorAll('th.sortable').forEach(th => th.onclick = () => {
      const s = th.dataset.sort; st.dir = st.sort === s && st.dir === 'desc' ? 'asc' : 'desc'; st.sort = s; load();
    });
    $('genBtn').onclick = async () => {
      $('genBtn').disabled = true;
      try {
        const r = await SX.api('/api/events/generate', { method: 'POST', body: { scenario: $('scenario').value } });
        SX.toast(r.eventsCreated + ' simulated events created, ' + r.alertsCreated + ' alert(s) raised'); reload();
      } catch (e) { SX.toast(e.message, 'error'); } finally { $('genBtn').disabled = false; }
    };
    load();
  });
})();
