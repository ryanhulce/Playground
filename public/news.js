// "News" tab: Healthcare / IT & Security industry news, duplicate headlines grouped.
(() => {
  const el = (id) => document.getElementById(id);
  const ui = { main: el('news-main'), summary: el('news-summary'), range: el('news-range'), mine: el('news-mine'), search: el('news-search') };
  let nd = null;
  let topic = localStorage.getItem('newsTopic') || 'healthcare';
  const expanded = new Set();

  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const ago = (d) => { const s = (Date.now() - new Date(d)) / 1000; return s < 3600 ? `${Math.max(1, Math.round(s / 60))}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`; };
  const TYPE = { hack: 'hack', outage: 'outage' };

  function render() {
    if (!nd) return;
    if (!nd.updatedAt) { ui.main.innerHTML = '<p class="muted pad">Loading news…</p>'; return; }
    const cutoff = Date.now() - +ui.range.value * 3600e3;
    const q = ui.search.value.trim().toLowerCase();
    const items = (nd.topics[topic] || []).filter((i) => new Date(i.lastUpdate) >= cutoff && (!ui.mine.checked || i.vendor) &&
      (!q || `${i.title} ${i.source} ${i.places.join(' ')} ${(i.sources || []).map((s) => `${s.title} ${s.source}`).join(' ')}`.toLowerCase().includes(q)));
    const vendors = items.filter((i) => i.vendor).length;
    ui.summary.innerHTML = `<span class="chip">${items.length} stor${items.length === 1 ? 'y' : 'ies'}</span>${vendors ? `<span class="chip vendor-chip">⚠ ${vendors} about your vendors</span>` : ''}`;

    ui.main.innerHTML = items.map((i) => `
      <article class="news-item ${i.type} ${i.vendor ? 'vendor-row' : ''}">
        <a class="news-title" href="${esc(i.link)}" target="_blank" rel="noopener">${esc(i.title)}</a>
        <div class="item-meta">
          <span class="tag ${i.type}">${TYPE[i.type] || i.type}</span>
          ${i.vendor ? `<span class="vb vendor">⚠ Your vendor: ${esc(i.vendor.name)}</span>` : ''}
          ${i.sources ? `<button class="tag srcs" data-toggle="${i.id}">📰 ${i.sources.length} headlines · ${i.sourceCount} outlets ${expanded.has(i.id) ? '▴' : '▾'}</button>
            <span>first ${ago(i.published)} · latest ${ago(i.lastUpdate)}</span>` : `<span>${esc(i.source)}</span><span>${ago(i.published)}</span>`}
          ${i.places.length ? `<span>📍 ${esc(i.places.join(', '))}</span>` : ''}
        </div>
        ${i.sources && expanded.has(i.id) ? `<ul class="src-headlines">${i.sources.map((s) => `<li><a href="${esc(s.link)}" target="_blank" rel="noopener">${esc(s.title)}</a> <span class="muted">· ${esc(s.source)} · ${ago(s.published)}</span></li>`).join('')}</ul>` : ''}
      </article>`).join('') || `<p class="muted pad">No ${esc(nd.topicNames[topic] || '')} stories match.</p>`;
    ui.main.insertAdjacentHTML('beforeend', `<details class="svc-sources"><summary>Sources</summary><ul class="src-list">${
      nd.sources.map((s) => `<li><span>${esc(s.name)}</span><span class="${s.ok ? 'muted' : 'bad'}" title="${esc(s.error || '')}">${s.ok ? s.count : 'failed'}</span></li>`).join('')}</ul></details>`);
  }

  async function load() {
    try {
      nd = await (await fetch('/api/news')).json();
      render();
      if (!nd.updatedAt) setTimeout(load, 3000);
    } catch (err) {
      ui.main.innerHTML = `<p class="pad">Could not reach server: ${esc(err.message)}</p>`;
    }
  }

  const setTopic = (t) => {
    topic = t;
    localStorage.setItem('newsTopic', t);
    document.querySelectorAll('#news-topic button').forEach((b) => b.classList.toggle('on', b.dataset.topic === t));
    render();
  };
  el('news-topic').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) setTopic(b.dataset.topic); });
  ui.main.addEventListener('click', (e) => {
    const t = e.target.closest('[data-toggle]');
    if (t) { expanded.has(t.dataset.toggle) ? expanded.delete(t.dataset.toggle) : expanded.add(t.dataset.toggle); render(); }
  });
  ui.range.addEventListener('change', render);
  ui.mine.addEventListener('change', render);
  ui.search.addEventListener('input', render);
  setTopic(topic);

  let loaded = false;
  const onTab = (tab) => { if (tab === 'news') { if (!loaded) { loaded = true; load(); } else render(); } };
  window.addEventListener('tabshown', (e) => onTab(e.detail));
  if (location.hash.startsWith('#news')) onTab('news');
  setInterval(() => { if (loaded) load(); }, 10 * 60 * 1000);
})();
