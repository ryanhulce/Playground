// Morning digest: one summary of the last 24 hours, posted to Teams at DIGEST_HOUR (default 7)
// in DIGEST_TZ (default America/New_York), and viewable any time at /digest.
const store = require('./store');
const teams = require('./teams');
const { watchSet, siteUrl, recent } = require('./alerts');
const { VENDORS } = require('./vulns');

const HOUR = Number.isFinite(+process.env.DIGEST_HOUR) && process.env.DIGEST_HOUR !== '' ? +process.env.DIGEST_HOUR : 7;
const TZ = process.env.DIGEST_TZ || 'America/New_York';
const day = 864e5;
const within = (d, ms) => Date.now() - new Date(d).getTime() < ms;
const vendorName = (key) => VENDORS.find((v) => v.key === key)?.name || key;

function localParts(date = new Date()) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', hour12: false })
    .formatToParts(date).map((x) => [x.type, x.value]));
  return { date: `${p.year}-${p.month}-${p.day}`, hour: +p.hour % 24 };
}

// Build the digest as plain data: a list of sections, each with lines { text, link }.
function build({ incidents, services, vulns, health, news }) {
  const watch = watchSet();
  const sections = [];
  const add = (icon, title, lines, more = 0) => { if (lines.length) sections.push({ icon, title, lines, more }); };
  const top = (list, n) => ({ lines: list.slice(0, n), more: Math.max(0, list.length - n) });

  // Services with problems right now
  const svc = (services?.services || []).filter((s) => s.status !== 'ok').sort((a, b) => (a.status === 'major' ? -1 : 1) - (b.status === 'major' ? -1 : 1));
  add('🟥', 'Services with problems now', svc.map((s) => ({ text: `${s.status === 'major' ? 'Major outage' : 'Issues'}: ${s.name}${s.official?.label && s.official.status !== 'ok' ? ` (${s.official.label})` : ''}`, link: s.official?.page || `${siteUrl()}/#services` })));

  // Vulnerabilities for your vendors
  const kev = (vulns?.exploited || []).filter((v) => watch.has(v.vendorKey) && within(v.dateAdded + 'T23:59:59Z', 2 * day));
  add('⚠️', 'Newly exploited vulnerabilities (CISA) in your vendors', kev.map((v) => ({ text: `${v.vendor} ${v.product}: ${v.cve}, ${v.name}${v.ransomware ? ' (ransomware)' : ''}`, link: `https://nvd.nist.gov/vuln/detail/${v.cve}` })));
  // New advisories by first publication (Microsoft re-dates whole months when it revises one entry).
  const adv = (vulns?.advisories || []).filter((a) => watch.has(a.vendorKey) && (a.severity === 'CRITICAL' || a.exploited) && within(a.published, day));
  add('🛡️', 'Critical vendor advisories', adv.map((a) => ({ text: `${a.vendor}: ${a.title}${a.score ? ` (CVSS ${a.score})` : ''}`, link: a.link })));
  const crit = {};
  for (const v of vulns?.newCritical || []) if (watch.has(v.vendorKey) && (v.cvss?.score || 0) >= 9 && within(v.published, day)) (crit[v.vendorKey] ||= []).push(v);
  add('🔴', 'New critical vulnerabilities (not yet known to be exploited)', Object.entries(crit).sort((a, b) => b[1].length - a[1].length)
    .map(([k, l]) => ({ text: `${vendorName(k)}: ${l.length} (CVSS up to ${Math.max(...l.map((v) => v.cvss.score))})`, link: `${siteUrl()}/#vulns?vendor=${k}` })));

  // Healthcare vendor alerts (last 24 h) and healthcare ransomware volume
  const hc = recent(200).filter((a) => ['rw', 'device', 'recall'].includes(a.kind) && within(a.at, day));
  add('🏥', 'Healthcare vendor alerts', hc.map((a) => ({ text: `${a.title}: ${a.detail}`, link: a.link })));
  const rw24 = (health?.ransomware || []).filter((r) => r.healthcare && within(r.discovered, day));
  if (rw24.length) {
    const us = rw24.filter((r) => r.country === 'US').length;
    add('🚨', 'Healthcare ransomware', [{ text: `${rw24.length} healthcare organisations posted on ransomware leak sites in the last 24 hours (${us} in the US)`, link: `${siteUrl()}/#health` }]);
  }

  // Significant internet outages
  const net = (incidents?.items || []).filter((i) => i.type === 'internet' && (i.ongoing || within(i.published, day)));
  const n = top(net.map((i) => ({ text: i.title, link: i.link })), 6);
  add('🌐', 'Significant internet outages', n.lines, n.more);

  // Top news by number of outlets
  for (const [key, icon, title] of [['healthcare', '📰', 'Top healthcare news'], ['it', '💻', 'Top IT & security news']]) {
    const items = (news?.topics?.[key] || []).filter((i) => within(i.lastUpdate, day)).sort((a, b) => b.sourceCount - a.sourceCount || b.lastUpdate.localeCompare(a.lastUpdate));
    const t = top(items.map((i) => ({ text: `${i.title}${i.sourceCount > 1 ? ` (${i.sourceCount} outlets)` : ''}`, link: i.link })), 5);
    add(icon, title, t.lines, t.more);
  }

  const date = new Date().toLocaleDateString('en-US', { timeZone: TZ, weekday: 'long', month: 'long', day: 'numeric' });
  return { title: `☀️ Morning digest: ${date}`, sections, generatedAt: new Date().toISOString() };
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function html(d) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(d.title)}</title><style>
body{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:820px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}.muted{color:#8b98a8;font-size:13px}
h2{font-size:15px;margin:26px 0 8px;padding-bottom:6px;border-bottom:1px solid #262f3a}ul{margin:0;padding-left:20px}li{margin:5px 0}
a{color:#e6edf3;text-decoration:none}a:hover{color:#4ea1ff;text-decoration:underline}.back{color:#4ea1ff}</style></head><body><main>
<h1>${esc(d.title)}</h1><p class="muted">Last 24 hours, generated ${esc(new Date(d.generatedAt).toLocaleString('en-US', { timeZone: TZ, timeStyle: 'short', dateStyle: 'medium' }))} (${esc(TZ)}). <a class="back" href="/">Open the dashboard</a></p>
${d.sections.length ? d.sections.map((s) => `<h2>${s.icon} ${esc(s.title)}</h2><ul>${s.lines.map((l) => `<li>${l.link ? `<a href="${esc(l.link)}" target="_blank" rel="noopener">${esc(l.text)}</a>` : esc(l.text)}</li>`).join('')}${s.more ? `<li class="muted">…and ${s.more} more on the dashboard</li>` : ''}</ul>`).join('') : '<p>Quiet day: nothing to report for your vendors.</p>'}
</main></body></html>`;
}

async function send(d) {
  const mdLink = (l) => (l.link ? `[${l.text.replace(/[[\]]/g, '')}](${l.link})` : l.text);
  await teams.postCard({
    title: d.title,
    body: d.sections.length ? d.sections.flatMap((s) => [
      teams.text(`${s.icon} **${s.title}**`, { spacing: 'Medium' }),
      teams.text(s.lines.slice(0, 8).map((l) => `- ${mdLink(l)}`).join('\n') + (s.more || s.lines.length > 8 ? `\n- …and ${s.more + Math.max(0, s.lines.length - 8)} more` : '')),
    ]) : [teams.text('Quiet day: nothing to report for your vendors.')],
    actions: [{ title: 'Open full digest', url: `${siteUrl()}/digest` }, { title: 'Open dashboard', url: siteUrl() }],
  });
}

// Called every few minutes: send once per day, at or after DIGEST_HOUR local time.
let sending = false;
async function maybeSend(getStates) {
  if (!teams.configured() || sending) return;
  const s = store.load();
  const { date, hour } = localParts();
  if (hour < HOUR || s.lastDigest === date) return;
  const states = getStates();
  if (!states.vulns?.updatedAt || !states.services?.updatedAt) return; // wait until the data has loaded
  sending = true;
  try {
    await send(build(states));
    s.lastDigest = date;
    store.save();
    console.log(`[${new Date().toISOString()}] morning digest sent to Teams`);
  } catch (err) { console.error('digest delivery failed (will retry):', err.message); }
  finally { sending = false; }
}

module.exports = { build, html, send, maybeSend, HOUR, TZ };
