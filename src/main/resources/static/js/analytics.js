(function () {
  const $ = id => document.getElementById(id);
  const charts = {};
  const iso = d => d.toISOString().slice(0, 10);

  function draw(id, type, obj, opts, colors) {
    const labels = Object.keys(obj), vals = Object.values(obj);
    const pal = colors || SX.chartColors;
    const ds = { data: vals, backgroundColor: type === 'line' ? 'rgba(255,38,63,.15)' : pal, borderColor: type === 'line' ? '#FF263F' : '#151515', fill: type === 'line', tension: .35, label: 'Count' };
    if (charts[id]) { charts[id].data.labels = labels; charts[id].data.datasets[0].data = vals; charts[id].update(); return; }
    charts[id] = new Chart($(id), { type, data: { labels, datasets: [ds] }, options: Object.assign({ maintainAspectRatio: false, plugins: { legend: { display: type === 'doughnut' || type === 'pie', position: 'bottom' } }, scales: type === 'doughnut' || type === 'pie' ? {} : { y: { beginAtZero: true, ticks: { precision: 0 } } } }, opts || {}) });
  }

  async function load() {
    try {
      const d = await SX.api('/api/analytics?' + SX.qs({ from: $('from').value, to: $('to').value }));
      $('state').innerHTML = '';
      $('summary').textContent = d.totalEvents + ' events, ' + d.totalAlerts + ' alerts in range';
      if (!SX.chartDefaults()) { $('state').innerHTML = SX.empty('Chart library could not be loaded (check your internet connection).', '!'); return; }
      draw('cTime', 'line', d.eventsOverTime);
      draw('cSev', 'bar', d.alertsBySeverity, null, ['#5AA9FF', '#FFB347', '#FF7A3D', '#FF263F']);
      draw('cCat', 'doughnut', d.eventsByCategory);
      draw('cOpen', 'doughnut', d.openVsResolved, null, ['#FF263F', '#00D69B']);
      draw('cRule', 'bar', d.ruleActivity, { indexAxis: 'y' });
      draw('cInc', 'bar', Object.assign({}, prefix(d.incidentsByStatus, ''), prefix(d.incidentsBySeverity, 'sev ')));
    } catch (e) { SX.toast(e.message, 'error'); }
  }
  function prefix(o, p) { const r = {}; Object.keys(o).forEach(k => r[p + k.toLowerCase()] = o[k]); return r; }

  function reset() { const t = new Date(), f = new Date(); f.setDate(t.getDate() - 6); $('from').value = iso(f); $('to').value = iso(t); }

  document.addEventListener('DOMContentLoaded', () => {
    reset(); $('apply').onclick = load; $('reset').onclick = () => { reset(); load(); };
    load();
  });
})();
