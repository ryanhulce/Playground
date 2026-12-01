// Alert engine: spots new events for your vendors, remembers what it has already reported
// (lib/store.js), shows recent alerts on the site and posts them to Teams (lib/teams.js).
//
// The first time each kind of alert runs, everything already present is recorded as "seen"
// without alerting, so turning alerts on doesn't flood the channel with old news.
const store = require('./store');
const teams = require('./teams');
const { VENDORS } = require('./vulns');

const day = 864e5;
const ago = (d) => Date.now() - new Date(d).getTime();
const siteUrl = () => process.env.SITE_URL || (process.env.WEBSITE_HOSTNAME ? `https://${process.env.WEBSITE_HOSTNAME}` : 'http://localhost:3000');

// Vendors you care about: the Vulnerabilities tab's default list, or ALERT_VENDORS=cisco,f5,epic,…
function watchSet() {
  const custom = String(process.env.ALERT_VENDORS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return new Set(custom.length ? custom : VENDORS.filter((v) => v.watch).map((v) => v.key));
}
const vendorName = (key) => VENDORS.find((v) => v.key === key)?.name || key;

// ---- turn the current data into candidate alerts (each with a stable key) ----
function candidates({ services, vulns, health }) {
  const watch = watchSet();
  const out = { kev: [], crit: [], adv: [], svc: [], rw: [], device: [], recall: [] };
  const ready = {};

  if (vulns?.updatedAt) {
    ready.kev = ready.crit = ready.adv = true;
    for (const v of vulns.exploited || []) {
      if (!watch.has(v.vendorKey) || ago(v.dateAdded) > 7 * day) continue;
      out.kev.push({ key: `kev:${v.cve}`, kind: 'kev', vendor: v.vendorKey, icon: '⚠️',
        title: `${v.vendor} ${v.product}: vulnerability being actively exploited`,
        detail: `${v.cve}: ${v.name}. CISA patch deadline ${v.dueDate}${v.ransomware ? '. Used in ransomware attacks' : ''}.`,
        link: `https://nvd.nist.gov/vuln/detail/${v.cve}`, site: `#vulns?vendor=${v.vendorKey}` });
    }
    for (const v of vulns.newCritical || []) {
      if (!watch.has(v.vendorKey) || (v.cvss?.score || 0) < 9 || ago(v.published) > 2 * day) continue;
      out.crit.push({ key: `crit:${v.cve}`, kind: 'crit', vendor: v.vendorKey, icon: '🔴', cve: v.cve, score: v.cvss.score,
        title: `${vendorName(v.vendorKey)}: new critical vulnerability`, detail: `${v.cve} (CVSS ${v.cvss.score}): ${v.description.slice(0, 160)}`,
        link: `https://nvd.nist.gov/vuln/detail/${v.cve}`, site: `#vulns?vendor=${v.vendorKey}` });
    }
    for (const a of vulns.advisories || []) {
      if (!watch.has(a.vendorKey) || !(a.severity === 'CRITICAL' || a.exploited)) continue;
      const exploitedN = (a.items || []).filter((c) => c.exploited).length;
      // New by first publication; for Microsoft also when a revision adds an exploited CVE (the key changes).
      if (ago(a.published) > 7 * day && !(a.vendorKey === 'microsoft' && exploitedN && ago(a.updated || a.published) < 2 * day)) continue;
      out.adv.push({ key: `adv:${a.vendorKey}:${a.id}${a.vendorKey === 'microsoft' ? `:x${exploitedN}` : ''}`, kind: 'adv', vendor: a.vendorKey, icon: '🛡️',
        title: `${a.vendor} security advisory${a.exploited ? ' (exploited)' : ''}`, detail: `${a.title}${a.score ? ` (CVSS ${a.score})` : ''}`,
        link: a.link, site: `#vulns?vendor=${a.vendorKey}` });
    }
  }

  if (services?.updatedAt) {
    ready.svc = true;
    const st = store.load().serviceStatus;
    const hour = new Date().toISOString().slice(0, 13);
    for (const s of services.services || []) {
      const prev = st[s.id];
      if (s.status === 'major' && prev && prev !== 'major') {
        out.svc.push({ key: `svc:${s.id}:${hour}`, kind: 'svc', icon: '🟥', title: `${s.name}: major outage`,
          detail: s.official?.label && s.official.status === 'major' ? `Official status: ${s.official.label}` : `${s.news.count6h} outage reports in the news in the last 6 hours${s.news.ddReports ? `, ~${s.news.ddReports.toLocaleString('en-US')} Downdetector reports` : ''}.`,
          link: s.official?.page || `${siteUrl()}/#services`, site: '#services' });
      } else if (prev === 'major' && s.status !== 'major') {
        out.svc.push({ key: `svcok:${s.id}:${hour}`, kind: 'svc', icon: '✅', title: `${s.name}: recovered`, detail: 'No longer showing a major outage.', link: `${siteUrl()}/#services`, site: '#services' });
      }
    }
  }

  if (health?.updatedAt) {
    ready.rw = ready.device = ready.recall = true;
    for (const r of health.ransomware || []) {
      if (!r.vendor || ago(r.discovered) > 7 * day) continue;
      out.rw.push({ key: `rw:${r.victim}|${r.group}`, kind: 'rw', icon: '🚨', title: `${r.vendor.name}: listed by ransomware group ${r.group}`,
        detail: `"${r.victim}" was posted on the ${r.group} leak site. This is the gang's claim; check with the vendor.`, link: r.link, site: '#health' });
    }
    for (const a of health.deviceAdvisories || []) {
      if (!a.vendor || ago(a.updated) > 14 * day) continue;
      out.device.push({ key: `icsma:${a.id}:${a.updated}`, kind: 'device', icon: '🩺', title: `${a.vendor.name}: CISA medical-device advisory`,
        detail: `${a.id}: ${a.title}${a.maxCvss ? ` (CVSS ${a.maxCvss})` : ''}`, link: a.link, site: '#health' });
    }
    for (const r of health.recalls || []) {
      if (!r.vendor || ago(r.date) > 30 * day) continue;
      out.recall.push({ key: `recall:${r.eventId}`, kind: 'recall', icon: '⚠️', title: `${r.vendor.name}: FDA Class I recall`,
        detail: `${r.firm}: ${r.product.slice(0, 140)}`, link: r.link, site: '#health' });
    }
  }
  return { out, ready };
}

// ---- detect new alerts, record them, deliver ----
function check(states) {
  const s = store.load();
  const { out, ready } = candidates(states);
  const fresh = [];
  for (const [kind, list] of Object.entries(out)) {
    if (!ready[kind]) continue;
    const baseline = !s.baselined[kind];
    for (const a of list) {
      if (s.seen[a.key]) continue;
      s.seen[a.key] = new Date().toISOString();
      if (!baseline) fresh.push(a);
    }
    s.baselined[kind] = true;
  }
  // Remember service statuses for next time (to spot changes).
  for (const svc of states.services?.services || []) s.serviceStatus[svc.id] = svc.status;

  // Several new critical CVEs for one vendor become one alert ("F5: 12 new critical vulnerabilities").
  const crit = fresh.filter((a) => a.kind === 'crit');
  const merged = fresh.filter((a) => a.kind !== 'crit');
  const byVendor = {};
  for (const a of crit) (byVendor[a.vendor] ||= []).push(a);
  for (const [vendor, list] of Object.entries(byVendor)) {
    if (list.length === 1) { merged.push(list[0]); continue; }
    const top = list.sort((a, b) => b.score - a.score);
    merged.push({ ...top[0], key: `critgroup:${vendor}:${Date.now()}`, title: `${vendorName(vendor)}: ${list.length} new critical vulnerabilities`,
      detail: `CVSS up to ${top[0].score}: ${top.slice(0, 4).map((a) => a.cve).join(', ')}${list.length > 4 ? '…' : ''}`, link: `${siteUrl()}/${top[0].site}` });
  }

  const now = new Date().toISOString();
  for (const a of merged) s.alerts.push({ ...a, at: now, delivered: false });
  if (merged.length || Object.keys(ready).length) store.save();
  if (merged.length) console.log(`[${now}] ${merged.length} new alert(s): ${merged.map((a) => a.title).join(' | ')}`);
  return deliver();
}

let delivering = false;
async function deliver() {
  if (!teams.configured() || delivering) return;
  const s = store.load();
  // Only send recent undelivered alerts (don't dump a backlog when Teams is first configured).
  const pending = s.alerts.filter((a) => !a.delivered && ago(a.at) < day);
  if (!pending.length) return;
  delivering = true;
  try {
    const batch = pending.slice(0, 15);
    await teams.postCard({
      title: batch.length === 1 ? `${batch[0].icon} ${batch[0].title}` : `🔔 ${pending.length} new alerts`,
      body: batch.flatMap((a) => (batch.length === 1 ? [] : [teams.text(`${a.icon} **${a.title}**`, { spacing: 'Medium' })]).concat(
        teams.text(`${a.detail} [Details](${a.link})`, { isSubtle: batch.length > 1 }))),
      actions: [{ title: 'Open dashboard', url: `${siteUrl()}/${batch.length === 1 ? batch[0].site : ''}` }],
    });
    for (const a of batch) a.delivered = true;
    if (pending.length > batch.length) console.log(`${pending.length - batch.length} alerts left for the next Teams message`);
    store.save();
  } catch (err) {
    console.error('Teams delivery failed (will retry):', err.message);
  } finally { delivering = false; }
}

function recent(limit = 50) {
  return store.load().alerts.slice(-limit).reverse().map(({ key, kind, icon, title, detail, link, site, at, delivered }) => ({ key, kind, icon, title, detail, link, site, at, delivered }));
}

// Test message, at most once every 5 minutes (the site is public).
async function sendTest() {
  const s = store.load();
  if (Date.now() - (s.lastTestAt || 0) < 5 * 60e3) throw new Error('A test was sent in the last 5 minutes. Try again shortly.');
  s.lastTestAt = Date.now();
  store.save();
  await teams.postCard({
    title: '✅ Outage & Hack Map is connected to this channel',
    body: [teams.text('You will get alerts here for your vendors (exploited and critical vulnerabilities, vendor advisories, major outages, ransomware listings, device advisories and recalls), plus a morning digest.')],
    actions: [{ title: 'Open dashboard', url: siteUrl() }],
  });
}

module.exports = { check, recent, sendTest, watchSet, siteUrl };
