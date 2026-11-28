(function () {
  const $ = id => document.getElementById(id);
  const st = { page: 0 };
  const LABEL = { ACKNOWLEDGED: 'Acknowledge', INVESTIGATING: 'Start investigating', RESOLVED: 'Resolve', OPEN: 'Reopen' };

  async function load() {
    $('state').innerHTML = SX.loading();
    try {
      const d = await SX.api('/api/alerts?' + SX.qs({ q: $('q').value, severity: $('severity').value, status: $('status').value, page: st.page, size: 15 }));
      $('rows').innerHTML = d.items.map(a => '<tr class="click" data-id="' + a.id + '"><td class="mono">#' + a.id + '</td><td>' + SX.esc(a.title) + (a.live ? ' <span class="badge live">LIVE</span>' : '') + (a.responseAction ? ' <span class="badge resp">' + SX.esc(a.responseAction) + '</span>' : '') + '</td><td>' + SX.sev(a.severity) + '</td><td>' + SX.status(a.status) +
        '</td><td class="mono">' + SX.esc(a.sourceIp || '-') + '</td><td class="mono">' + SX.esc(a.mitreId) + '</td><td class="mono">' + a.eventCount + '</td><td class="muted">' + SX.time(a.createdAt) + '</td></tr>').join('');
      $('state').innerHTML = d.items.length ? '' : SX.empty('No alerts match. Generate simulated events to trigger detections.', '&#9888;');
      SX.pager($('pager'), d, p => { st.page = p; load(); });
      document.querySelectorAll('#rows tr').forEach(r => r.onclick = () => detail(r.dataset.id));
    } catch (e) { $('state').innerHTML = SX.empty(e.message, '!'); }
  }

  async function detail(id) {
    SX.openModal(SX.loading());
    try {
      const d = await SX.api('/api/alerts/' + id), a = d.alert;
      const evs = d.events.length ? '<div class="table-wrap"><table><thead><tr><th>Time</th><th>Type</th><th>IP</th><th>User</th><th>Country</th></tr></thead><tbody>' +
        d.events.map(e => '<tr><td class="muted">' + SX.time(e.createdAt) + '</td><td class="mono">' + SX.esc(e.eventType) + '</td><td class="mono">' + SX.esc(e.sourceIp) + '</td><td>' + SX.esc(e.username || '-') + '</td><td>' + SX.esc(e.country || '-') + '</td></tr>').join('') + '</tbody></table></div>' : SX.empty('No associated events');
      const notes = d.notes.length ? d.notes.map(n => '<div class="note"><b>' + SX.esc(n.author) + '</b> <span class="muted mono">' + SX.time(n.createdAt) + '</span><div>' + SX.esc(n.note) + '</div></div>').join('') : '<div class="muted">No notes yet.</div>';
      SX.openModal('<h3>Alert #' + a.id + ' ' + SX.sev(a.severity) + '<button class="x" onclick="SX.closeModal()" aria-label="Close">&times;</button></h3>' +
        '<dl class="kv"><dt>Title</dt><dd>' + SX.esc(a.title) + '</dd><dt>Status</dt><dd>' + SX.status(a.status) + '</dd><dt>Source IP</dt><dd class="mono">' + SX.esc(a.sourceIp || '-') + '</dd>' +
        '<dt>MITRE ATT&amp;CK</dt><dd class="mono">' + SX.esc(a.mitreId) + '</dd><dt>Created</dt><dd>' + SX.time(a.createdAt) + '</dd><dt>Acknowledged</dt><dd>' + SX.time(a.acknowledgedAt) +
        '</dd><dt>Origin</dt><dd>' + (a.live ? '<span class="badge live">LIVE</span> real activity' : '<span class="badge sim">SIM</span> simulated') + '</dd><dt>Admin response</dt><dd>' + SX.esc(a.responseAction ? a.responseAction + ' by ' + a.responseBy : '-') + '</dd><dt>Resolved</dt><dd>' + SX.time(a.resolvedAt) + '</dd><dt>Assigned to</dt><dd>' + SX.esc(a.assignedTo || '-') + '</dd><dt>Description</dt><dd>' + SX.esc(a.description) + '</dd></dl>' +
        '<div class="row mt">' + d.allowedTransitions.map(t => '<button class="btn ' + (t === 'RESOLVED' ? 'primary' : '') + ' sm" data-t="' + t + '">' + LABEL[t] + '</button>').join('') +
        '<span class="spacer"></span><button class="btn sm" id="mkInc">Create incident</button></div>' +
        '<h2 class="mt muted" style="font-size:12px">ASSOCIATED EVENTS (' + d.events.length + ')</h2>' + evs +
        '<h2 class="mt muted" style="font-size:12px">NOTES</h2>' + notes +
        '<textarea id="noteText" placeholder="Add an analyst note..." maxlength="4000"></textarea><div class="row mt"><button class="btn sm" id="addNote">Add note</button></div>');
      document.querySelectorAll('[data-t]').forEach(b => b.onclick = async () => {
        try { await SX.api('/api/alerts/' + id + '/status', { method: 'POST', body: { status: b.dataset.t } }); SX.toast('Alert ' + b.dataset.t.toLowerCase()); detail(id); load(); }
        catch (e) { SX.toast(e.message, 'error'); }
      });
      $('addNote').onclick = async () => {
        try { await SX.api('/api/alerts/' + id + '/notes', { method: 'POST', body: { note: $('noteText').value } }); SX.toast('Note added'); detail(id); }
        catch (e) { SX.toast(e.message, 'error'); }
      };
      $('mkInc').onclick = async () => {
        try {
          const i = await SX.api('/api/incidents', { method: 'POST', body: { title: a.title, description: a.description, severity: a.severity, alertId: a.id } });
          SX.toast('Incident #' + i.id + ' created'); SX.closeModal();
        } catch (e) { SX.toast(e.message, 'error'); }
      };
    } catch (e) { SX.closeModal(); SX.toast(e.message, 'error'); }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    SX.fillSelect($('severity'), ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], 'All severities');
    SX.fillSelect($('status'), ['OPEN', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED'], 'All statuses');
    const reload = () => { st.page = 0; load(); };
    $('q').oninput = SX.debounce(reload); $('severity').onchange = reload; $('status').onchange = reload;
    await load();
    const open = new URLSearchParams(location.search).get('open');
    if (open) detail(open);
  });
})();
