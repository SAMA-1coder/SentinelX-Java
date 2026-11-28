(function () {
  const $ = id => document.getElementById(id);

  async function load() {
    $('state').innerHTML = SX.loading();
    try {
      const d = await SX.api('/api/threat-intel?' + SX.qs({ q: $('q').value }));
      $('rows').innerHTML = d.indicators.map(i => '<tr class="click" data-ip="' + SX.esc(i.ip) + '"><td class="mono">' + SX.esc(i.ip) + '</td><td>' + SX.esc(i.country || '-') + '</td><td class="mono">' + i.eventCount +
        '</td><td class="mono">' + i.alertCount + '</td><td>' + SX.sev(i.risk) + '</td><td class="muted">' + SX.time(i.lastSeen) + '</td><td class="muted">' + SX.esc(i.context) + '</td></tr>').join('');
      $('state').innerHTML = d.indicators.length ? '' : SX.empty('No indicators yet. Generate simulated events first.', '&#9678;');
      document.querySelectorAll('#rows tr').forEach(r => r.onclick = () => detail(r.dataset.ip));
    } catch (e) { $('state').innerHTML = SX.empty(e.message, '!'); }
  }

  async function detail(ip) {
    SX.openModal(SX.loading());
    try {
      const d = await SX.api('/api/threat-intel/detail?' + SX.qs({ ip }));
      SX.openModal('<h3><span class="mono">' + SX.esc(ip) + '</span><button class="x" onclick="SX.closeModal()" aria-label="Close">&times;</button></h3>' +
        '<div class="sim-banner">Context from local simulated data only.</div>' +
        '<h2 class="muted" style="font-size:12px">ALERTS (' + d.alerts.length + ')</h2>' +
        (d.alerts.length ? d.alerts.map(a => '<div class="note"><a href="/alerts?open=' + a.id + '">#' + a.id + '</a> ' + SX.esc(a.title) + ' ' + SX.sev(a.severity) + ' ' + SX.status(a.status) + '</div>').join('') : '<div class="muted">None</div>') +
        '<h2 class="mt muted" style="font-size:12px">RECENT EVENTS (' + d.events.length + ')</h2><div class="table-wrap"><table><tbody>' +
        d.events.map(e => '<tr><td class="muted">' + SX.time(e.createdAt) + '</td><td class="mono">' + SX.esc(e.eventType) + '</td><td>' + SX.sev(e.severity) + '</td><td>' + SX.esc(e.username || '-') + '</td></tr>').join('') + '</tbody></table></div>');
    } catch (e) { SX.closeModal(); SX.toast(e.message, 'error'); }
  }

  async function loadBlocked() {
    if (!$('blockedCard')) return;
    try {
      const list = await SX.api('/api/blocked-ips');
      $('blkRows').innerHTML = list.map(b => '<tr><td class="mono">' + SX.esc(b.ipAddress) + '</td><td class="muted">' + SX.esc(b.reason || '-') + '</td><td>' + SX.esc(b.blockedBy) +
        '</td><td class="muted">' + SX.time(b.createdAt) + '</td><td>' + (b.expiresAt ? SX.time(b.expiresAt) : '<span class="badge sev-CRITICAL">PERMANENT</span>') +
        '</td><td><button class="btn sm" data-unblock="' + b.id + '">Unblock</button></td></tr>').join('');
      $('blkState').innerHTML = list.length ? '' : SX.empty('No IP addresses are blocked.', '&#10003;');
      document.querySelectorAll('[data-unblock]').forEach(btn => btn.onclick = async () => {
        try { await SX.api('/api/blocked-ips/' + btn.dataset.unblock + '/unblock', { method: 'POST' }); SX.toast('IP unblocked'); loadBlocked(); }
        catch (e) { SX.toast(e.message, 'error'); }
      });
    } catch (e) { $('blkState').innerHTML = SX.empty(e.message, '!'); }
  }
  window.SX_onLiveAction = () => { load(); loadBlocked(); };

  document.addEventListener('DOMContentLoaded', () => {
    loadBlocked();
    if ($('blkBtn')) $('blkBtn').onclick = async () => {
      try {
        await SX.api('/api/blocked-ips', { method: 'POST', body: { ip: $('blkIp').value.trim(), minutes: parseInt($('blkMin').value, 10) } });
        SX.toast('IP blocked'); $('blkIp').value = ''; loadBlocked();
      } catch (e) { SX.toast(e.message, 'error'); }
    };
    const ip = new URLSearchParams(location.search).get('ip');
    if (ip) $('q').value = ip;
    $('q').oninput = SX.debounce(load);
    load();
  });
})();
