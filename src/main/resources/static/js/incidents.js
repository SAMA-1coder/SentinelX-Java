(function () {
  const $ = id => document.getElementById(id);
  const st = { page: 0 };
  const SEVS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  let analysts = [];
  const opts = (list, sel) => list.map(v => '<option ' + (v === sel ? 'selected' : '') + ' value="' + SX.esc(v) + '">' + SX.esc(v) + '</option>').join('');

  async function load() {
    $('state').innerHTML = SX.loading();
    try {
      const d = await SX.api('/api/incidents?' + SX.qs({ q: $('q').value, severity: $('severity').value, status: $('status').value, page: st.page, size: 15 }));
      $('rows').innerHTML = d.items.map(i => '<tr class="click" data-id="' + i.id + '"><td class="mono">#' + i.id + '</td><td>' + SX.esc(i.title) + '</td><td>' + SX.sev(i.severity) + '</td><td>' + SX.status(i.status) +
        '</td><td>' + SX.esc(i.assignedTo || 'Unassigned') + '</td><td class="muted">' + SX.time(i.createdAt) + '</td></tr>').join('');
      $('state').innerHTML = d.items.length ? '' : SX.empty('No incidents yet. Create one here or from an alert.', '&#9873;');
      SX.pager($('pager'), d, p => { st.page = p; load(); });
      document.querySelectorAll('#rows tr').forEach(r => r.onclick = () => detail(r.dataset.id));
    } catch (e) { $('state').innerHTML = SX.empty(e.message, '!'); }
  }

  function newForm() {
    SX.openModal('<h3>New incident<button class="x" onclick="SX.closeModal()" aria-label="Close">&times;</button></h3>' +
      '<label for="nTitle">Title</label><input id="nTitle" style="width:100%" maxlength="200"><label for="nSev">Severity</label><select id="nSev">' + opts(SEVS, 'MEDIUM') + '</select>' +
      '<label for="nDesc">Description</label><textarea id="nDesc" maxlength="4000"></textarea><div class="field-error" id="nErr"></div>' +
      '<div class="row mt"><button class="btn primary" id="nSave">Create incident</button></div>');
    $('nSave').onclick = async () => {
      try {
        const i = await SX.api('/api/incidents', { method: 'POST', body: { title: $('nTitle').value, description: $('nDesc').value, severity: $('nSev').value } });
        SX.toast('Incident #' + i.id + ' created'); SX.closeModal(); load();
      } catch (e) { $('nErr').textContent = e.message; }
    };
  }

  async function detail(id) {
    SX.openModal(SX.loading());
    try {
      const d = await SX.api('/api/incidents/' + id), i = d.incident, resolved = i.status === 'RESOLVED';
      SX.openModal('<h3>Incident #' + i.id + ' ' + SX.status(i.status) + '<button class="x" onclick="SX.closeModal()" aria-label="Close">&times;</button></h3>' +
        '<dl class="kv"><dt>Title</dt><dd>' + SX.esc(i.title) + '</dd><dt>Created</dt><dd>' + SX.time(i.createdAt) + ' by ' + SX.esc(i.createdBy || '-') + '</dd><dt>Resolved</dt><dd>' + SX.time(i.resolvedAt) + '</dd></dl>' +
        '<div class="row mt"><div><label for="eSev">Severity</label><select id="eSev">' + opts(SEVS, i.severity) + '</select></div>' +
        '<div><label for="eAsg">Assigned analyst</label><select id="eAsg"><option value="">Unassigned</option>' + opts(analysts, i.assignedTo) + '</select></div></div>' +
        '<label for="eDesc">Description</label><textarea id="eDesc" maxlength="4000">' + SX.esc(i.description || '') + '</textarea>' +
        '<div class="row mt"><button class="btn sm" id="eSave">Save changes</button>' +
        (resolved ? '<button class="btn sm" id="eReopen">Reopen</button>' : (i.status === 'OPEN' ? '<button class="btn sm" id="eInv">Start investigating</button>' : '') + '<button class="btn primary sm" id="eRes">Resolve</button>') + '</div>' +
        '<h2 class="mt muted" style="font-size:12px">LINKED ALERTS (' + d.alerts.length + ')</h2>' +
        (d.alerts.length ? d.alerts.map(a => '<div class="note"><a href="/alerts?open=' + a.id + '">#' + a.id + '</a> ' + SX.esc(a.title) + ' ' + SX.sev(a.severity) + ' ' + SX.status(a.status) + '</div>').join('') : '<div class="muted">None linked.</div>') +
        '<div class="row mt"><input id="lnk" type="number" min="1" placeholder="Alert ID" style="width:120px"><button class="btn sm" id="lnkBtn">Link alert</button></div>' +
        '<h2 class="mt muted" style="font-size:12px">NOTES</h2>' +
        (d.notes.length ? d.notes.map(n => '<div class="note"><b>' + SX.esc(n.author) + '</b> <span class="muted mono">' + SX.time(n.createdAt) + '</span><div>' + SX.esc(n.note) + '</div></div>').join('') : '<div class="muted">No notes yet.</div>') +
        '<textarea id="nText" placeholder="Add a note..." maxlength="4000"></textarea><div class="row mt"><button class="btn sm" id="nAdd">Add note</button></div>');

      const act = async (fn, msg) => { try { await fn(); SX.toast(msg); detail(id); load(); } catch (e) { SX.toast(e.message, 'error'); } };
      const upd = body => SX.api('/api/incidents/' + id, { method: 'PUT', body });
      $('eSave').onclick = () => act(async () => {
        await upd({ description: $('eDesc').value, severity: $('eSev').value });
        await SX.api('/api/incidents/' + id + '/assign', { method: 'POST', body: { assignee: $('eAsg').value } });
      }, 'Incident updated');
      if ($('eRes')) $('eRes').onclick = () => act(() => upd({ status: 'RESOLVED' }), 'Incident resolved');
      if ($('eInv')) $('eInv').onclick = () => act(() => upd({ status: 'INVESTIGATING' }), 'Investigation started');
      if ($('eReopen')) $('eReopen').onclick = () => act(() => upd({ status: 'OPEN' }), 'Incident reopened');
      $('lnkBtn').onclick = () => act(() => SX.api('/api/incidents/' + id + '/alerts', { method: 'POST', body: { alertId: Number($('lnk').value) } }), 'Alert linked');
      $('nAdd').onclick = () => act(() => SX.api('/api/incidents/' + id + '/notes', { method: 'POST', body: { note: $('nText').value } }), 'Note added');
    } catch (e) { SX.closeModal(); SX.toast(e.message, 'error'); }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    SX.fillSelect($('severity'), SEVS, 'All severities'); SX.fillSelect($('status'), ['OPEN', 'INVESTIGATING', 'RESOLVED'], 'All statuses');
    try { analysts = await SX.api('/api/incidents/analysts'); } catch (e) { /* non fatal */ }
    const reload = () => { st.page = 0; load(); };
    $('q').oninput = SX.debounce(reload); $('severity').onchange = reload; $('status').onchange = reload; $('newBtn').onclick = newForm;
    load();
  });
})();
