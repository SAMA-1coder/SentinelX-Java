(function () {
  const $ = id => document.getElementById(id);
  const admin = document.body.getAttribute('data-admin') === 'true';

  async function load() {
    $('state').innerHTML = SX.loading();
    try {
      const list = await SX.api('/api/rules');
      $('state').innerHTML = '';
      $('rows').innerHTML = list.map(x => { const r = x.rule; return '<tr data-id="' + r.id + '"><td><b>' + SX.esc(r.ruleName) + '</b><div class="muted">' + SX.esc(r.description) + '</div></td>' +
        '<td class="mono">' + SX.esc(r.mitreId) + '</td><td>' + SX.sev(r.severity) + '</td>' +
        '<td><input type="number" class="mono thr" min="1" max="1000" value="' + r.thresholdCount + '" style="width:80px" ' + (admin ? '' : 'disabled') + ' aria-label="Threshold"></td>' +
        '<td><input type="number" class="mono win" min="1" max="1440" value="' + r.timeWindowMinutes + '" style="width:80px" ' + (admin ? '' : 'disabled') + ' aria-label="Window minutes"></td>' +
        '<td class="mono">' + x.alertCount + '</td><td class="muted">' + SX.time(r.lastTriggeredAt) + '</td>' +
        '<td><label class="switch"><input type="checkbox" class="tgl" ' + (r.enabled ? 'checked' : '') + ' ' + (admin ? '' : 'disabled') + ' aria-label="Enable rule"><span></span></label></td>' +
        '<td>' + (admin ? '<button class="btn sm save">Save</button>' : '') + '</td></tr>'; }).join('');
      document.querySelectorAll('#rows tr').forEach(tr => {
        const id = tr.dataset.id;
        tr.querySelector('.tgl').onchange = async e => {
          try { await SX.api('/api/rules/' + id + '/toggle', { method: 'POST', body: { enabled: e.target.checked } }); SX.toast('Rule ' + (e.target.checked ? 'enabled' : 'disabled')); }
          catch (err) { SX.toast(err.message, 'error'); e.target.checked = !e.target.checked; }
        };
        const s = tr.querySelector('.save');
        if (s) s.onclick = async () => {
          try {
            await SX.api('/api/rules/' + id, { method: 'PUT', body: { thresholdCount: parseInt(tr.querySelector('.thr').value, 10), timeWindowMinutes: parseInt(tr.querySelector('.win').value, 10) } });
            SX.toast('Rule updated - effective immediately'); load();
          } catch (err) { SX.toast(err.message, 'error'); }
        };
      });
    } catch (e) { $('state').innerHTML = SX.empty(e.message, '!'); }
  }
  document.addEventListener('DOMContentLoaded', load);
})();
