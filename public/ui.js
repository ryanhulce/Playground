// Shared UI: situation bar, phone "Filters" buttons, and the Map tab's swipe-up news panel.
(() => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // ---------- situation bar ----------
  const bar = document.getElementById('situation');
  async function loadSituation() {
    try {
      const s = await (await fetch('/api/situation')).json();
      if (!s.ready) { setTimeout(loadSituation, 5000); return; }
      bar.dataset.level = s.level;
      bar.innerHTML = `<span class="sit-level">${s.level === 'clear' ? '✅' : s.level === 'action' ? '⛔' : '👀'} ${esc(s.label)}</span>` +
        (s.items.length
          ? `<span class="sit-items">${s.items.map((i) => `<a class="sit-item ${i.level}" href="${esc(i.tab)}" title="${esc(i.title || '')}">${i.icon} ${esc(i.text)}</a>`).join('')}</span>`
          : '<span class="sit-items"><span class="sit-quiet">Nothing needs attention for your vendors right now.</span></span>');
    } catch { /* keep the previous state */ }
  }
  loadSituation();
  setInterval(loadSituation, 2 * 60 * 1000);

  // ---------- "Filters" buttons (phones) ----------
  // The Map header has one in the HTML; each tab's toolbar gets one here.
  document.querySelectorAll('.svc-toolbar').forEach((tb, i) => {
    tb.id ||= `toolbar-${i}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'filters-toggle';
    btn.dataset.target = tb.id;
    btn.setAttribute('aria-expanded', 'false');
    btn.textContent = '⚙ Filters';
    tb.firstElementChild.after(btn);
  });
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('.filters-toggle');
    if (!btn) return;
    const target = document.getElementById(btn.dataset.target);
    const open = !target.classList.contains('filters-open');
    target.classList.toggle('filters-open', open);
    btn.setAttribute('aria-expanded', String(open));
    btn.classList.toggle('on', open);
  });

  // ---------- Map tab: news list as a bottom sheet on phones ----------
  const aside = document.querySelector('#view-map aside');
  const phone = () => window.matchMedia('(max-width: 800px)').matches;
  const setSheet = (open) => { aside.classList.toggle('sheet-open', open); };
  aside.querySelector('.sheet-handle').addEventListener('click', () => setSheet(!aside.classList.contains('sheet-open')));
  aside.querySelector('.stats').addEventListener('click', () => { if (phone()) setSheet(!aside.classList.contains('sheet-open')); });
  // Swipe up / down on the handle area.
  let startY = null;
  aside.addEventListener('touchstart', (e) => { if (e.target.closest('.sheet-handle, .stats, .list-head')) startY = e.touches[0].clientY; }, { passive: true });
  aside.addEventListener('touchend', (e) => {
    if (startY == null) return;
    const dy = e.changedTouches[0].clientY - startY;
    if (Math.abs(dy) > 30) setSheet(dy < 0);
    startY = null;
  }, { passive: true });
  // Tapping a story flies the map to it: lower the sheet so the pin is visible.
  aside.addEventListener('click', (e) => { if (phone() && e.target.closest('#list li[data-id] .item-title')) setSheet(false); });
})();
