// HHS breaches by US state: a choropleth (one-hue blue ramp, dark-mode anchored: low = dark,
// high = light), hover tooltip per state, click a state to filter the breach table.
window.StateMap = (() => {
  const NAME_TO_ABBR = {
    Alabama: 'AL', Alaska: 'AK', Arizona: 'AZ', Arkansas: 'AR', California: 'CA', Colorado: 'CO', Connecticut: 'CT', Delaware: 'DE',
    'District of Columbia': 'DC', Florida: 'FL', Georgia: 'GA', Hawaii: 'HI', Idaho: 'ID', Illinois: 'IL', Indiana: 'IN', Iowa: 'IA',
    Kansas: 'KS', Kentucky: 'KY', Louisiana: 'LA', Maine: 'ME', Maryland: 'MD', Massachusetts: 'MA', Michigan: 'MI', Minnesota: 'MN',
    Mississippi: 'MS', Missouri: 'MO', Montana: 'MT', Nebraska: 'NE', Nevada: 'NV', 'New Hampshire': 'NH', 'New Jersey': 'NJ',
    'New Mexico': 'NM', 'New York': 'NY', 'North Carolina': 'NC', 'North Dakota': 'ND', Ohio: 'OH', Oklahoma: 'OK', Oregon: 'OR',
    Pennsylvania: 'PA', 'Rhode Island': 'RI', 'South Carolina': 'SC', 'South Dakota': 'SD', Tennessee: 'TN', Texas: 'TX', Utah: 'UT',
    Vermont: 'VT', Virginia: 'VA', Washington: 'WA', 'West Virginia': 'WV', Wisconsin: 'WI', Wyoming: 'WY', 'Puerto Rico': 'PR',
    Guam: 'GU', 'United States Virgin Islands': 'VI', 'American Samoa': 'AS', 'Commonwealth of the Northern Mariana Islands': 'MP',
  };
  // Reference sequential blue, dark mode: steps 700 -> 100 (5 classes). Zero = neutral surface.
  const RAMP = ['#0e3d7e', '#1b64be', '#338ced', '#84b9f3', '#cce3fd'];
  const ZERO = '#1b232d';

  let el = null, map = null, layer = null, geo = null, loading = null;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => Number(n).toLocaleString();
  const compact = (n) => Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(n);

  function loadGeo() {
    loading ||= fetch('/vendor/geo/us-states-10m.json').then((r) => r.json()).then((topo) => {
      geo = topojson.feature(topo, topo.objects.states);
      for (const f of geo.features) f.properties.abbr = NAME_TO_ABBR[f.properties.name] || null;
    });
    return loading;
  }

  // Class breaks: quantiles of the non-zero values (at most 5 distinct classes).
  function breaks(values) {
    const v = values.filter((x) => x > 0).sort((a, b) => a - b);
    if (!v.length) return [];
    const q = [0.2, 0.4, 0.6, 0.8].map((p) => v[Math.min(v.length - 1, Math.floor(p * v.length))]);
    return [...new Set(q)];
  }
  const classOf = (x, br) => (x <= 0 ? -1 : br.filter((b) => x > b).length);

  // slot: element to place the map in. rows: HHS breach rows. metric: 'reports' | 'people'.
  async function mount(slot, rows, { metric, selected, onPick }) {
    if (!el) {
      el = document.createElement('div');
      el.className = 'statemap';
    }
    slot.appendChild(el);
    await loadGeo();
    if (!map) {
      map = L.map(el, { zoomControl: true, attributionControl: true, scrollWheelZoom: false, minZoom: 2, maxZoom: 7, zoomSnap: 0.25 });
      map.attributionControl.setPrefix(false).addAttribution('Boundaries: Natural Earth');
      map.fitBounds([[24.5, -125], [49.5, -66.5]]);
    }
    // Totals per state
    const stats = {};
    for (const b of rows) {
      if (!b.state) continue;
      const s = (stats[b.state] ||= { reports: 0, people: 0, top: null });
      s.reports++;
      s.people += b.individuals;
      if (!s.top || b.individuals > s.top.individuals) s.top = b;
    }
    const value = (abbr) => stats[abbr]?.[metric] || 0;
    const br = breaks(Object.keys(stats).map(value));

    if (layer) layer.remove();
    layer = L.geoJSON(geo, {
      style: (f) => {
        const c = classOf(value(f.properties.abbr), br);
        const isSel = selected && f.properties.abbr === selected;
        return { color: isSel ? '#ffffff' : '#0d1117', weight: isSel ? 2.5 : 1, fillColor: c < 0 ? ZERO : RAMP[Math.min(c, RAMP.length - 1)], fillOpacity: 1 };
      },
      onEachFeature: (f, lyr) => {
        const s = stats[f.properties.abbr];
        lyr.bindTooltip(`<b>${esc(f.properties.name)}</b><br>${s ? `${fmt(s.reports)} breach report${s.reports === 1 ? '' : 's'} · ${fmt(s.people)} people${s.top ? `<br><span class="muted">Largest: ${esc(s.top.entity)} (${fmt(s.top.individuals)})</span>` : ''}` : 'No reports in this period'}`, { sticky: true, className: 'statemap-tip' });
        lyr.on('mouseover', () => lyr.setStyle({ weight: 2.5, color: '#4ea1ff' }));
        lyr.on('mouseout', () => layer.resetStyle(lyr));
        lyr.on('click', () => f.properties.abbr && onPick(f.properties.abbr === selected ? '' : f.properties.abbr));
      },
    }).addTo(map);
    setTimeout(() => map.invalidateSize(), 0);

    // Legend: class ranges
    const label = (x) => (metric === 'people' ? compact(x) : fmt(x));
    const edges = [0, ...br];
    const items = edges.map((lo, i) => {
      const hi = br[i];
      const from = lo + 1;
      const text = hi == null ? `${label(from)}+` : label(from) === label(hi) ? label(hi) : `${label(from)}–${label(hi)}`;
      return `<span><i style="background:${RAMP[Math.min(i, RAMP.length - 1)]}"></i>${text}</span>`;
    });
    return `<span><i style="background:${ZERO}"></i>none</span>${items.join('')}`;
  }

  return { mount };
})();
