(function () {
  const $ = id => document.getElementById(id);
  const kv = (k, v) => '<dt>' + k + '</dt><dd>' + v + '</dd>';

  function render(d) {
    const p = d.profile, s = d.system;
    $('profile').innerHTML = kv('Username', '<span class="mono">' + SX.esc(p.username) + '</span>') + kv('Role', SX.sev(p.role === 'ADMIN' ? 'CRITICAL' : 'LOW').replace('>' + (p.role === 'ADMIN' ? 'CRITICAL' : 'LOW') + '<', '>' + SX.esc(p.role) + '<')) +
      kv('Last sign-in', SX.time(p.lastLoginAt)) + kv('Member since', SX.time(p.createdAt));
    $('displayName').value = p.displayName || ''; $('refresh').value = p.refreshIntervalSeconds; $('theme').value = p.theme;
    $('system').innerHTML = kv('Application', SX.esc(s.application)) + kv('Version', SX.esc(s.version)) + kv('Mode', SX.esc(s.mode)) +
      kv('Database', '<span class="dot ' + (s.database === 'CONNECTED' ? 'ok' : 'bad') + '"></span>' + SX.esc(s.database)) + kv('Database host', '<span class="mono">' + SX.esc(s.databaseHost) + '</span>') +
      kv('Java', SX.esc(s.javaVersion)) + kv('Spring Boot', SX.esc(s.springBoot));
  }

  document.addEventListener('DOMContentLoaded', async () => {
    try { render(await SX.api('/api/settings')); } catch (e) { SX.toast(e.message, 'error'); }
    $('save').onclick = async () => {
      $('err').textContent = '';
      try {
        const p = await SX.api('/api/settings', { method: 'PUT', body: { displayName: $('displayName').value, refreshIntervalSeconds: parseInt($('refresh').value, 10), theme: $('theme').value } });
        document.documentElement.setAttribute('data-theme', p.theme);
        SX.toast('Settings saved'); render(await SX.api('/api/settings'));
      } catch (e) { $('err').textContent = e.message; SX.toast(e.message, 'error'); }
    };
  });
})();
