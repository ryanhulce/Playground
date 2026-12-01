// Vendor security advisories straight from the vendor (often hours or days ahead of NVD / CISA).
//  - Cisco PSIRT RSS          (CVE numbers; severity added from NVD by lib/vulns.js)
//  - Fortinet PSIRT RSS       ("CVSSv3 Score: x" in each advisory)
//  - Palo Alto Networks JSON  (severity and score per advisory)
//  - Ivanti security-advisory blog RSS (monthly security updates)
//  - Microsoft Security Update Guide CVRF (Patch Tuesday): one entry per monthly release, listing
//    Microsoft's own Critical-rated and exploited CVEs (Chromium / Linux / third-party entries dropped)
// F5 has no public advisory feed; its CVEs reach NVD the same day and are covered by lib/vulns.js.
const { parseFeed, UA } = require('./sources');

const ADV_DAYS = +process.env.ADVISORY_DAYS || 30;
const TIMEOUT = 60000;
const since = () => new Date(Date.now() - ADV_DAYS * 864e5);

async function fetchText(url, headers = {}) {
  const res = await fetch(url, { headers: { 'user-agent': UA, ...headers }, signal: AbortSignal.timeout(TIMEOUT) });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.text();
}
const cvesIn = (text) => [...new Set(String(text).match(/CVE-\d{4}-\d{4,}/g) || [])];
const sevFor = (score) => (score == null ? null : score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW');
const iso = (d) => { const t = new Date(d); return isNaN(t) ? null : t.toISOString(); };

async function cisco() {
  const items = parseFeed(await fetchText('https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml'));
  if (!items.length) throw new Error('Cisco feed returned no advisories (temporary problem at Cisco?)');
  return items.map((i) => ({
    vendorKey: 'cisco', vendor: 'Cisco', id: (i.link.match(/(cisco-sa-[\w-]+)/i) || [])[1] || i.title,
    title: i.title, link: i.link.split('?')[0], /* drop RSS tracking parameters */ published: iso(i.date.replace(/\.0$/, '').replace(' ', 'T') + (/(Z|[+-]\d\d:?\d\d)$/.test(i.date) ? '' : 'Z')),
    summary: i.summary.slice(0, 280), cves: cvesIn(`${i.title} ${i.summary}`), score: null, severity: /informational|advance notification|hardening release/i.test(i.title) ? 'INFO' : null,
  }));
}

async function fortinet() {
  const items = parseFeed(await fetchText('https://filestore.fortinet.com/fortiguard/rss/ir.xml'));
  return items.map((i) => {
    const score = +((i.summary.match(/CVSSv3 Score:\s*([\d.]+)/i) || [])[1]) || null;
    return {
      vendorKey: 'fortinet', vendor: 'Fortinet', id: (i.link.match(/FG-IR-[\w-]+/i) || [i.title])[0],
      title: i.title, link: i.link, published: iso(i.date), summary: i.summary.replace(/CVSSv3 Score:\s*[\d.]+\s*/i, '').slice(0, 280),
      cves: cvesIn(`${i.title} ${i.summary}`), score, severity: sevFor(score),
    };
  });
}

async function paloalto() {
  const list = JSON.parse(await fetchText('https://security.paloaltonetworks.com/json/?sort=-date', { accept: 'application/json' }));
  return list.filter((x) => x.baseSeverity && x.baseSeverity !== 'INFORMATIONAL').map((x) => ({
    vendorKey: 'paloalto', vendor: 'Palo Alto Networks', id: x.ID, title: x.title,
    link: `https://security.paloaltonetworks.com/${encodeURIComponent(x.ID)}`, published: iso(x.date),
    summary: String(x.problem || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 280),
    cves: cvesIn(`${x.ID} ${x.title}`), score: +x.baseScore || null, severity: String(x.baseSeverity).toUpperCase(),
  }));
}

async function ivanti() {
  const items = parseFeed(await fetchText('https://www.ivanti.com/blog/topics/security-advisory/rss'));
  return items.map((i) => ({
    vendorKey: 'ivanti', vendor: 'Ivanti', id: i.link, title: i.title, link: i.link, published: iso(i.date),
    summary: i.summary.slice(0, 280), cves: cvesIn(`${i.title} ${i.summary}`), score: null, severity: null,
  }));
}

// Microsoft: the monthly CVRF document is ~20 MB, so cache it and re-download at most every 6 hours.
const msCache = new Map(); // id -> { fetchedAt, current, entry }
async function microsoft() {
  const updates = JSON.parse(await fetchText('https://api.msrc.microsoft.com/cvrf/v3.0/updates', { accept: 'application/json' })).value || [];
  const recent = updates.filter((u) => new Date(u.InitialReleaseDate) >= since() || new Date(u.CurrentReleaseDate) >= since())
    .sort((a, b) => String(b.InitialReleaseDate).localeCompare(String(a.InitialReleaseDate))).slice(0, 2);
  const out = [];
  for (const u of recent) {
    const cached = msCache.get(u.ID);
    if (cached && cached.current === u.CurrentReleaseDate && Date.now() - cached.fetchedAt < 6 * 3600e3) { out.push(cached.entry); continue; }
    const d = JSON.parse(await fetchText(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${encodeURIComponent(u.ID)}`, { accept: 'application/json' }));
    const val = (t) => t?.Description?.Value;
    const own = /^(?!Chromium).{5,160}\bVulnerability$/; // Microsoft's own naming; drops Chromium, Linux kernel, open-source entries
    const cves = [];
    for (const v of d.Vulnerability || []) {
      const title = v.Title?.Value || '';
      const sev = (v.Threats || []).find((t) => t.Type === 3 && val(t))?.Description.Value || null;
      const exploited = /Exploited:Yes/.test((v.Threats || []).find((t) => t.Type === 1 && val(t))?.Description.Value || '');
      if (!exploited && !(sev === 'Critical' && own.test(title))) continue;
      const score = Math.max(0, ...(v.CVSSScoreSets || []).map((s) => +s.BaseScore || 0)) || null;
      cves.push({ cve: v.CVE, title, score, exploited, link: `https://msrc.microsoft.com/update-guide/vulnerability/${v.CVE}` });
    }
    cves.sort((a, b) => b.exploited - a.exploited || (b.score || 0) - (a.score || 0));
    const month = new Date(u.InitialReleaseDate).toLocaleString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' });
    const exploitedN = cves.filter((c) => c.exploited).length;
    const entry = {
      vendorKey: 'microsoft', vendor: 'Microsoft', id: u.ID,
      title: `Microsoft ${month} security updates (Patch Tuesday): ${cves.filter((c) => !c.exploited).length} critical${exploitedN ? `, ${exploitedN} exploited` : ''}`,
      link: `https://msrc.microsoft.com/update-guide/releaseNote/${encodeURIComponent(u.ID)}`,
      published: iso(u.InitialReleaseDate), updated: iso(u.CurrentReleaseDate),
      summary: exploitedN ? `Exploited: ${cves.filter((c) => c.exploited).map((c) => `${c.cve} (${c.title})`).join('; ')}` : '',
      cves: cves.map((c) => c.cve), items: cves.slice(0, 120),
      score: cves.length ? Math.max(...cves.map((c) => c.score || 0)) : null, severity: 'CRITICAL', exploited: exploitedN > 0,
    };
    msCache.set(u.ID, { fetchedAt: Date.now(), current: u.CurrentReleaseDate, entry });
    out.push(entry);
  }
  return out;
}

const FEEDS = [
  ['Cisco PSIRT advisories', cisco],
  ['Fortinet PSIRT advisories', fortinet],
  ['Palo Alto Networks advisories', paloalto],
  ['Ivanti security advisories', ivanti],
  ['Microsoft security updates (MSRC)', microsoft],
];

// Returns raw advisories from the last ADV_DAYS days; severity enrichment happens in lib/vulns.js.
async function fetchAdvisories() {
  const results = await Promise.allSettled(FEEDS.map(([, fn]) => fn()));
  const sources = [];
  const items = [];
  const cutoff = since().toISOString();
  results.forEach((r, i) => {
    const [name] = FEEDS[i];
    if (r.status !== 'fulfilled') { sources.push({ name, ok: false, count: 0, error: String(r.reason?.message || r.reason) }); return; }
    const recent = r.value.filter((a) => a.published && (a.updated || a.published) >= cutoff);
    sources.push({ name, ok: true, count: recent.length });
    items.push(...recent);
  });
  return { items, sources, days: ADV_DAYS };
}

module.exports = { fetchAdvisories };
