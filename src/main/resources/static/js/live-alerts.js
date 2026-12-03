/* Admin-only live attack popup: polls for live alerts that need a decision. */
(function () {
  const KEY = 'sx-live-later';
  let current = null, busy = false, started = false;
  const baseTitle = document.title;
  const $ = id => document.getElementById(id);
  const sig = a => a.id + ':' + a.eventCount;
  const later = () => { try { return JSON.parse(sessionStorage.getItem(KEY) || '{}'); } catch (e) { return {}; } };
  const setLater = m => { try { sessionStorage.setItem(KEY, JSON.stringify(m)); } catch (e) { /* storage unavailable */ } };

  function hide() {
    $('liveBg').classList.remove('open');
    current = null;
    document.title = baseTitle;
  }

  async function show(a, yourIp) {
    current = a;
    let evs = [];
    try {
      const d = await SX.api('/api/alerts/' + a.id);
      evs = d.events.slice().sort((x, y) => y.id - x.id).slice(0, 5);
    } catch (e) { /* details are optional */ }
    const own = a.sourceIp && yourIp && a.sourceIp === yourIp;
    $('liveModal').innerHTML =
      '<div class="live-head"><span class="dot bad"></span>' + (a.watching ? 'WATCHED ATTACK CONTINUES' : 'LIVE ATTACK DETECTED') + '</div>' +
      '<h3>' + SX.esc(a.title) + ' ' + SX.sev(a.severity) + '</h3>' +
      '<dl class="kv"><dt>Source IP</dt><dd class="mono">' + SX.esc(a.sourceIp || '-') + '</dd>' +
      '<dt>Attempts</dt><dd class="mono">' + a.eventCount + (a.watching ? ' (' + a.newSinceWatch + ' new since you chose to wait)' : '') + '</dd>' +
      '<dt>MITRE ATT&amp;CK</dt><dd class="mono">' + SX.esc(a.mitreId) + '</dd>' +
      '<dt>First seen</dt><dd>' + SX.time(a.createdAt) + '</dd>' +
      '<dt>What happened</dt><dd>' + SX.esc(a.description) + '</dd></dl>' +
      (evs.length ? '<div class="table-wrap mt"><table><thead><tr><th>Time</th><th>Type</th><th>Username / detail</th></tr></thead><tbody>' +
        evs.map(e => '<tr><td class="muted">' + SX.time(e.createdAt) + '</td><td class="mono">' + SX.esc(e.eventType) + '</td><td>' + SX.esc(e.username || String(e.description || '-').replace('[LIVE] ', '')) + '</td></tr>').join('') +
        '</tbody></table></div>' : '') +
      (own ? '<div class="sim-banner mt">This is your own IP address. If you block it, nobody can sign in from this computer until the block ends. You stay signed in and can unblock it from Threat Intelligence.</div>' : '') +
      '<div class="live-actions mt">' +
        '<button class="btn" id="lvIgnore" title="False positive: close the alert">Ignore</button>' +
        '<span class="live-block"><select id="lvMinutes" aria-label="Block duration">' +
          '<option value="15">15 minutes</option><option value="60" selected>1 hour</option><option value="1440">24 hours</option><option value="0">Permanent</option>' +
        '</select><button class="btn primary" id="lvBlock">Block IP</button></span>' +
        '<button class="btn" id="lvWatch" title="Keep watching; you will be alerted again if attempts continue">Wait for more tries</button>' +
        '<button class="btn sm" id="lvLater">Decide later</button>' +
      '</div>' +
      '<div class="muted mt" style="font-size:12px">Only administrators can take these actions. Every decision is written to the audit trail.</div>';
    $('liveBg').classList.add('open');
    document.title = '(!) LIVE ATTACK - ' + baseTitle;
    $('lvIgnore').onclick = () => act('IGNORE');
    $('lvBlock').onclick = () => act('BLOCK');
    $('lvWatch').onclick = () => act('WATCH');
    $('lvLater').onclick = () => { const m = later(); m[sig(a)] = 1; setLater(m); hide(); };
  }

  async function act(action) {
    if (!current) return;
    const minutes = parseInt($('lvMinutes').value, 10);
    const btns = document.querySelectorAll('#liveModal button');
    btns.forEach(b => { b.disabled = true; });
    try {
      await SX.api('/api/alerts/' + current.id + '/response', { method: 'POST', body: { action: action, minutes: minutes } });
      SX.toast(action === 'BLOCK' ? 'IP ' + current.sourceIp + ' blocked' : action === 'IGNORE' ? 'Alert ignored' : 'Watching for more attempts');
      hide();
      if (window.SX_onLiveAction) window.SX_onLiveAction();
    } catch (e) {
      SX.toast(e.message, 'error');
      btns.forEach(b => { b.disabled = false; });
    }
  }

  async function poll() {
    if (current || busy) return;
    busy = true;
    try {
      const d = await SX.api('/api/alerts/live-pending');
      const l = later();
      const next = d.alerts.find(a => !l[sig(a)]);
      if (next) await show(next, d.yourIp);
    } catch (e) { /* ignore polling errors */ } finally { busy = false; }
  }

  function start() {
    if (started) return;
    started = true;
    poll();
    setInterval(poll, 4000);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
