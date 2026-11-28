(function () {
  const $ = id => document.getElementById(id);
  const kv = (k, v) => '<dt>' + k + '</dt><dd>' + v + '</dd>';

  function render(d) {
    const p = d.profile, s = d.system;
    $('profile').innerHTML = kv('Username', '<span class="mono">' + SX.esc(p.username) + '</span>') + kv('Role', SX.sev(p.role === 'ADMIN' ? 'CRITICAL' : 'LOW').replace('>' + (p.role === 'ADMIN' ? 'CRITICAL' : 'LOW') + '<', '>' + SX.esc(p.role) + '<')) +
      kv('Last sign-in', SX.time(p.lastLoginAt)) + kv('Member since', SX.time(p.createdAt));
    $('displayName').value = p.displayName || ''; $('email').value = p.email || ''; $('refresh').value = p.refreshIntervalSeconds; $('theme').value = p.theme;
    $('system').innerHTML = kv('Application', SX.esc(s.application)) + kv('Version', SX.esc(s.version)) + kv('Mode', SX.esc(s.mode)) +
      kv('Database', '<span class="dot ' + (s.database === 'CONNECTED' ? 'ok' : 'bad') + '"></span>' + SX.esc(s.database)) + kv('Database host', '<span class="mono">' + SX.esc(s.databaseHost) + '</span>') + kv('Email delivery', SX.esc(s.emailDelivery)) +
      kv('Java', SX.esc(s.javaVersion)) + kv('Spring Boot', SX.esc(s.springBoot));
  }

  async function loadMail() {
    if (!$('mailCard')) return;
    try {
      const d = await SX.api('/api/mailbox');
      $('mailMode').textContent = d.mode;
      if (d.smtp) $('mailHelp').textContent = 'Real email is configured. Sent messages are listed here without their content.';
      $('mailList').innerHTML = d.messages.length ? d.messages.map(m => '<div class="note"><b>' + SX.esc(m.subject) + '</b> <span class="muted">to ' + SX.esc(m.to) + ' &middot; ' + SX.time(m.at) + ' &middot; ' + SX.esc(m.status) + '</span>' +
        '<pre class="mono" style="white-space:pre-wrap;margin:8px 0 0">' + SX.esc(m.body) + '</pre></div>').join('') : SX.empty('No emails yet.', '&#9993;');
    } catch (e) { $('mailList').innerHTML = SX.empty(e.message, '!'); }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    try { render(await SX.api('/api/settings')); } catch (e) { SX.toast(e.message, 'error'); }
    loadMail(); setInterval(loadMail, 5000);
    $('save').onclick = async () => {
      $('err').textContent = '';
      try {
        const p = await SX.api('/api/settings', { method: 'PUT', body: { displayName: $('displayName').value, refreshIntervalSeconds: parseInt($('refresh').value, 10), theme: $('theme').value, email: $('email').value.trim() } });
        document.documentElement.setAttribute('data-theme', p.theme);
        SX.toast('Settings saved'); render(await SX.api('/api/settings'));
      } catch (e) { $('err').textContent = e.message; SX.toast(e.message, 'error'); }
    };
  });
})();
