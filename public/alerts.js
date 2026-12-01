// 🔔 Alerts panel: recent alerts for your vendors, Teams connection status, test message, digest link.
(() => {
  const el = (id) => document.getElementById(id);
  const bell = el('bell'), panel = el('alerts-panel'), count = el('bell-count');
  let ad = null;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const ago = (d) => { const s = (Date.now() - new Date(d)) / 1000; return s < 3600 ? `${Math.max(1, Math.round(s / 60))}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`; };

  function render() {
    if (!ad) return;
    const day = ad.alerts.filter((a) => Date.now() - new Date(a.at) < 864e5).length;
    count.hidden = !day;
    count.textContent = day > 99 ? '99+' : day;
    const hh = String(ad.digest.hour).padStart(2, '0');
    el('alerts-status').innerHTML = ad.teamsConfigured
      ? `<span class="ok">● Teams connected.</span> Morning digest at ${hh}:00 (${esc(ad.digest.timeZone)})${ad.digest.lastSent ? `, last sent ${esc(ad.digest.lastSent)}` : ''}. <button id="alerts-test" type="button">Send test message</button>`
      : `<span class="off">● Teams not connected.</span> Alerts are shown here; set <code>TEAMS_WEBHOOK_URL</code> in Azure to get them in Teams.`;
    el('alerts-status').insertAdjacentHTML('beforeend', ` <a href="/digest" target="_blank" rel="noopener">Today's digest ↗</a>`);
    el('alerts-body').innerHTML = ad.alerts.length
      ? `<ul class="alert-list">${ad.alerts.map((a) => `<li><a href="${esc(a.site ? `/${a.site}` : a.link)}" data-site="${esc(a.site || '')}">${a.icon} <b>${esc(a.title)}</b></a>
          <div class="muted small">${esc(a.detail)} <a href="${esc(a.link)}" target="_blank" rel="noopener">Source ↗</a></div><div class="meta">${ago(a.at)}${ad.teamsConfigured ? (a.delivered ? ' · sent to Teams' : ' · not yet sent') : ''}</div></li>`).join('')}</ul>`
      : '<p class="muted pad">No alerts yet. When one of your vendors has a new exploited or critical vulnerability, advisory, outage, ransomware listing or recall, it appears here.</p>';
  }

  async function load() {
    try { ad = await (await fetch('/api/alerts')).json(); render(); } catch {}
  }
  const setOpen = (open) => { panel.hidden = !open; bell.setAttribute('aria-expanded', String(open)); if (open) load(); };
  bell.addEventListener('click', (e) => { e.stopPropagation(); setOpen(panel.hidden); });
  el('alerts-close').addEventListener('click', () => setOpen(false));
  document.addEventListener('click', (e) => { if (!panel.hidden && !panel.contains(e.target) && e.target !== bell) setOpen(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setOpen(false); });
  panel.addEventListener('click', async (e) => {
    const go = e.target.closest('a[data-site]');
    if (go && go.dataset.site) { e.preventDefault(); location.hash = go.dataset.site; setOpen(false); return; }
    if (e.target.id === 'alerts-test') {
      e.target.disabled = true; e.target.textContent = 'Sending…';
      const r = await (await fetch('/api/alerts/test', { method: 'POST' })).json().catch(() => ({ ok: false, error: 'Network error' }));
      e.target.textContent = r.ok ? 'Sent ✓ Check Teams' : `Failed: ${r.error}`;
    }
  });
  load();
  setInterval(load, 5 * 60 * 1000);
})();
