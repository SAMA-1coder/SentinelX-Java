(function () {
  const $ = id => document.getElementById(id);
  let activityChart, sevChart, busy = false;

  function stat(label, value, cls) {
    return '<div class="card stat ' + (cls || '') + '"><div class="v">' + Number(value).toLocaleString() + '</div><div class="l">' + label + '</div></div>';
  }

  function render(d) {
    const s = d.stats;
    $('stats').innerHTML = stat('Total events', s.totalEvents) + stat('Open alerts', s.openAlerts, s.openAlerts ? 'red' : '') +
      stat('Critical', s.criticalAlerts, s.criticalAlerts ? 'red' : '') + stat('High', s.highAlerts, s.highAlerts ? 'warn' : '') +
      stat('Acknowledged', s.acknowledgedAlerts) + stat('Resolved incidents', s.resolvedIncidents, 'ok');

    const sys = d.system;
    const row = (k, v, ok) => '<tr><td class="muted">' + k + '</td><td><span class="dot ' + (ok ? 'ok' : 'bad') + '"></span>' + SX.esc(v) + '</td></tr>';
    $('system').innerHTML = '<table><tbody>' + row('Database', sys.database, sys.database === 'ONLINE') +
      row('Detection engine', sys.detectionEngine, sys.detectionEngine === 'ACTIVE') +
      row('Rules enabled', sys.rulesEnabled + ' / ' + sys.rulesTotal, sys.rulesEnabled > 0) +
      '<tr><td class="muted">Mode</td><td><span class="badge sim">' + SX.esc(sys.mode) + '</span></td></tr></tbody></table>';

    $('recentAlerts').innerHTML = d.recentAlerts.length ? '<table><thead><tr><th>Alert</th><th>Severity</th><th>Source IP</th><th>Status</th><th>Time</th></tr></thead><tbody>' +
      d.recentAlerts.map(a => '<tr class="click" onclick="location.href=\'/alerts?open=' + a.id + '\'"><td>' + SX.esc(a.title) + (a.live ? ' <span class="badge live">LIVE</span>' : '') + '<div class="muted mono">' + SX.esc(a.mitreId) + '</div></td><td>' + SX.sev(a.severity) +
        '</td><td class="mono">' + SX.esc(a.sourceIp) + '</td><td>' + SX.status(a.status) + '</td><td class="muted">' + SX.time(a.createdAt) + '</td></tr>').join('') + '</tbody></table>'
      : SX.empty('No alerts yet. Generate simulated events to trigger detections.', '&#9888;');

    $('rules').innerHTML = '<table><thead><tr><th>Rule</th><th>MITRE</th><th>Threshold</th><th>State</th></tr></thead><tbody>' +
      d.rules.map(r => '<tr><td>' + SX.esc(r.ruleName) + '</td><td class="mono">' + SX.esc(r.mitreId) + '</td><td class="mono">' + r.thresholdCount + ' / ' + r.timeWindowMinutes + 'm</td><td><span class="dot ' + (r.enabled ? 'ok' : '') + '"></span>' + (r.enabled ? 'Enabled' : 'Disabled') + '</td></tr>').join('') + '</tbody></table>';

    $('activity').innerHTML = d.latestActivity.length ? d.latestActivity.map(a => '<div class="note"><b>' + SX.esc(a.action) + '</b> <span class="muted">by ' + SX.esc(a.username) + '</span><div class="muted">' + SX.esc(a.details) + '</div><div class="muted mono">' + SX.time(a.createdAt) + '</div></div>').join('') : SX.empty('No activity yet');

    $('recentEvents').innerHTML = d.recentEvents.length ? '<table><thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Source IP</th><th>User</th><th>Country</th></tr></thead><tbody>' +
      d.recentEvents.map(e => '<tr><td class="muted">' + SX.time(e.createdAt) + '</td><td class="mono">' + SX.esc(e.eventType) + ' ' + SX.origin(e.simulated) + '</td><td>' + SX.sev(e.severity) +
        '</td><td class="mono">' + SX.esc(e.sourceIp) + '</td><td>' + SX.esc(e.username || '-') + '</td><td>' + SX.esc(e.country || '-') + '</td></tr>').join('') + '</tbody></table>'
      : SX.empty('No events recorded yet.', '&#8801;');

    charts(d);
    $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString();
  }

  function charts(d) {
    if (!SX.chartDefaults()) return;
    const ta = d.threatActivity;
    if (!activityChart) {
      activityChart = new Chart($('activityChart'), { type: 'line', data: { labels: ta.labels, datasets: [
        { label: 'Events', data: ta.events, borderColor: '#FF263F', backgroundColor: 'rgba(255,38,63,.15)', fill: true, tension: .35 },
        { label: 'Alerts', data: ta.alerts, borderColor: '#FFB347', backgroundColor: 'rgba(255,179,71,.1)', tension: .35 }] },
        options: { maintainAspectRatio: false, animation: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } });
    } else { activityChart.data.labels = ta.labels; activityChart.data.datasets[0].data = ta.events; activityChart.data.datasets[1].data = ta.alerts; activityChart.update(); }

    const sd = d.severityDistribution, labels = Object.keys(sd), vals = Object.values(sd);
    if (!sevChart) {
      sevChart = new Chart($('sevChart'), { type: 'doughnut', data: { labels, datasets: [{ data: vals, backgroundColor: ['#5AA9FF', '#FFB347', '#FF7A3D', '#FF263F'], borderColor: '#151515' }] },
        options: { maintainAspectRatio: false, animation: false, cutout: '62%', plugins: { legend: { position: 'bottom' } } } });
    } else { sevChart.data.labels = labels; sevChart.data.datasets[0].data = vals; sevChart.update(); }
  }

  async function load(manual) {
    if (busy) return; busy = true;
    try {
      render(await SX.api('/api/dashboard'));
      $('liveDot').className = 'dot ok'; $('liveText').textContent = 'Live - every ' + SX.refreshMs() / 1000 + 's';
      if (manual) SX.toast('Dashboard refreshed');
    } catch (e) {
      $('liveDot').className = 'dot bad'; $('liveText').textContent = 'Connection problem';
      if (manual) SX.toast(e.message, 'error');
    } finally { busy = false; }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    $('stats').innerHTML = SX.loading();
    try {
      const meta = await SX.api('/api/events/meta');
      $('scenario').innerHTML = meta.scenarios.map(s => '<option value="' + s + '">' + s.replace(/_/g, ' ').toLowerCase() + '</option>').join('');
    } catch (e) { /* ignore */ }
    $('refreshBtn').onclick = () => load(true);
    $('genBtn').onclick = async () => {
      $('genBtn').disabled = true;
      try {
        const r = await SX.api('/api/events/generate', { method: 'POST', body: { scenario: $('scenario').value } });
        SX.toast(r.eventsCreated + ' simulated events created, ' + r.alertsCreated + ' alert(s) raised');
        await load(false);
      } catch (e) { SX.toast(e.message, 'error'); } finally { $('genBtn').disabled = false; }
    };
    await load(false);
    setInterval(() => load(false), SX.refreshMs());
  });
})();
