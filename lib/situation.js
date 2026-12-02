// Situation bar: one line, on every tab, saying whether anything needs attention right now.
// Level: "action" (red) / "watch" (amber) / "clear" (green), plus a few clickable items.
const { watchSet } = require('./alerts');
const { VENDORS } = require('./vulns');

const day = 864e5;
const within = (d, ms) => Date.now() - new Date(d).getTime() < ms;
const vendorName = (key) => VENDORS.find((v) => v.key === key)?.name || key;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
// Days until a YYYY-MM-DD deadline (end of that day, UTC); negative = overdue.
const daysUntil = (ymd) => Math.ceil((Date.parse(`${ymd}T23:59:59Z`) - Date.now()) / day);

function situation({ incidents, services, vulns, health }) {
  const watch = watchSet();
  const items = []; // { level: 'action'|'watch', icon, text, tab, title }

  // Services
  const svc = services?.services || [];
  const major = svc.filter((s) => s.status === 'major');
  const minor = svc.filter((s) => s.status === 'minor');
  if (major.length) items.push({ level: 'action', icon: '🔴', tab: '#services', text: major.length <= 2 ? `${major.map((s) => s.name.replace(/\s*\(.*\)$/, '')).join(' & ')}: major outage` : `${major.length} major outages`, title: major.map((s) => s.name).join(', ') });
  if (minor.length) items.push({ level: 'watch', icon: '🟠', tab: '#services', text: `${plural(minor.length, 'service')} with issues`, title: minor.map((s) => s.name).join(', ') });

  // Vulnerabilities in your vendors
  const kev = (vulns?.exploited || []).filter((v) => watch.has(v.vendorKey));
  const newlyExploited = kev.filter((v) => within(`${v.dateAdded}T23:59:59Z`, 7 * day));
  if (newlyExploited.length) {
    const vendors = [...new Set(newlyExploited.map((v) => vendorName(v.vendorKey)))];
    items.push({ level: 'action', icon: '⚠️', tab: '#vulns', text: `${plural(newlyExploited.length, 'newly exploited vulnerability', 'newly exploited vulnerabilities')} (${vendors.slice(0, 2).join(', ')}${vendors.length > 2 ? '…' : ''})`, title: newlyExploited.map((v) => `${v.cve} ${v.vendor} ${v.product}`).join('\n') });
  }
  const dueSoon = kev.filter((v) => v.dueDate && daysUntil(v.dueDate) >= 0 && daysUntil(v.dueDate) <= 7);
  if (dueSoon.length) {
    const next = Math.min(...dueSoon.map((v) => daysUntil(v.dueDate)));
    items.push({ level: 'watch', icon: '⏰', tab: '#vulns', text: `${plural(dueSoon.length, 'CISA patch deadline')} ${next === 0 ? 'today' : next === 1 ? 'tomorrow' : `within ${next} days`}`, title: dueSoon.map((v) => `${v.cve} ${v.vendor} ${v.product}: CISA deadline ${v.dueDate}`).join('\n') });
  }
  const crit = (vulns?.newCritical || []).filter((v) => watch.has(v.vendorKey) && (v.cvss?.score || 0) >= 9 && within(v.published, 2 * day));
  if (crit.length) {
    const byVendor = {};
    for (const v of crit) byVendor[v.vendorKey] = (byVendor[v.vendorKey] || 0) + 1;
    const top = Object.entries(byVendor).sort((a, b) => b[1] - a[1]);
    items.push({ level: 'watch', icon: '🛡️', tab: `#vulns${top.length === 1 ? `?vendor=${top[0][0]}` : ''}`, text: `${plural(crit.length, 'new critical vulnerability', 'new critical vulnerabilities')} (${top.slice(0, 2).map(([k]) => vendorName(k)).join(', ')}${top.length > 2 ? '…' : ''})`, title: top.map(([k, n]) => `${vendorName(k)}: ${n}`).join('\n') });
  }

  // Your vendors listed by ransomware gangs
  const rw = (health?.ransomware || []).filter((r) => r.vendor && within(r.discovered, 7 * day));
  for (const r of rw.slice(0, 2)) items.push({ level: 'action', icon: '🚨', tab: '#health', text: `${r.vendor.name.replace(/\s*\(.*\)$/, '')} listed by ransomware group ${r.group}`, title: `"${r.victim}" posted ${new Date(r.discovered).toDateString()}` });

  // Significant internet outages happening now
  const net = (incidents?.items || []).filter((i) => i.type === 'internet' && i.ongoing);
  if (net.length) items.push({ level: 'watch', icon: '🌐', tab: '#map', text: `${plural(net.length, 'internet outage')} ongoing`, title: net.map((i) => i.title).join('\n') });

  const level = items.some((i) => i.level === 'action') ? 'action' : items.length ? 'watch' : 'clear';
  const order = { action: 0, watch: 1 };
  items.sort((a, b) => order[a.level] - order[b.level]);
  return {
    level,
    label: { action: 'Action needed', watch: 'Worth watching', clear: 'All clear' }[level],
    items,
    ready: !!(services?.updatedAt && vulns?.updatedAt),
  };
}

module.exports = { situation, daysUntil };
