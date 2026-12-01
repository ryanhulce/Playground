// News tab: industry news in two topics, Healthcare and IT & Security. Headlines about the same
// event are grouped (lib/cluster.js); opinion pieces / explainers are dropped (lib/extract.js);
// stories about your vendors are flagged.
const { parseFeed, get } = require('./sources');
const { classify, locate } = require('./extract');
const { clusterNews } = require('./cluster');
const { vendorMatch } = require('./healthcare');
const crypto = require('crypto');

const gnews = (q) => `https://news.google.com/rss/search?q=${encodeURIComponent(q)}&hl=en-US&gl=US&ceid=US:en`;

// Google matches loosely, so each story must actually be on-topic.
const HEALTH_RE = /\b(hospitals?|health|healthcare|medical|medicine|patients?|clinics?|clinical|pharma\w*|pharmac(y|ies)|HIPAA|EHR|EMR|MyChart|Epic Systems|Cerner|Oracle Health|Change Healthcare|MEDITECH|Optum|nurs(e|es|ing)|dental|dentist|physicians?|doctors?|surg\w+|labs?|diagnostics?|radiology|imaging|insurers?|Medicare|Medicaid|behavioral|hospice|senior living|care (center|home)s?)\b/i;
// Product pages, trackers and event marketing that slip through the incident filter.
const NOT_NEWS = /\b(real-time .*tracker|threat intelligence platform|webinar|podcast|sponsored|press release:|top \d+|best \w+ (tools|software))\b/i;

const TOPICS = {
  healthcare: {
    name: 'Healthcare',
    relevant: (text) => HEALTH_RE.test(text),
    feeds: [
      ['Hospital cyberattacks', '(hospital OR hospitals OR "health system" OR clinic OR "medical center") (cyberattack OR ransomware OR "data breach" OR hacked) when:3d'],
      ['Hospital IT outages', '(hospital OR hospitals OR "health system") ("EHR outage" OR "IT outage" OR "network outage" OR "system outage" OR downtime OR diversion OR "paper charts") when:3d'],
      ['Health data breaches', '(HIPAA OR "patient data" OR "patient information" OR "health data") (breach OR leak OR exposed) when:3d'],
      ['Health IT vendors', '("Epic Systems" OR MyChart OR "Oracle Health" OR Cerner OR "Change Healthcare" OR MEDITECH OR athenahealth OR Optum) (outage OR breach OR cyberattack OR vulnerability OR down) when:7d'],
    ],
  },
  it: {
    name: 'IT & Security',
    relevant: () => true,
    feeds: [
      ['Downdetector', 'Downdetector when:2d'],
      ['ThousandEyes', 'ThousandEyes (outage OR disruption OR down) when:7d'],
      ['Cloud & platform outages', '(outage OR "went down" OR disruption) (AWS OR Azure OR "Google Cloud" OR Cloudflare OR "Microsoft 365" OR Salesforce OR Okta OR CrowdStrike) when:3d'],
      ['Exploited vulnerabilities', '("zero-day" OR "actively exploited" OR "critical vulnerability" OR "emergency patch") (Cisco OR Fortinet OR "Palo Alto" OR Ivanti OR F5 OR Citrix OR VMware OR Microsoft OR SonicWall) when:3d'],
      ['Ransomware & cyberattacks', '(ransomware OR cyberattack) ("IT systems" OR operations OR company OR outage) when:2d'],
    ],
  },
};

const id = (s) => crypto.createHash('sha1').update(s).digest('hex').slice(0, 12);

async function fetchFeed(name, query) {
  const xml = await get(gnews(query));
  return parseFeed(xml).map((it) => {
    let title = it.title;
    if (it.source && title.endsWith(` - ${it.source}`)) title = title.slice(0, -(it.source.length + 3));
    const summary = it.summary.startsWith(title) ? '' : it.summary.slice(0, 300);
    const d = new Date(it.date);
    return { title, summary, link: it.link, source: it.source || name, published: isNaN(d) ? new Date().toISOString() : d.toISOString() };
  });
}

async function collectNews() {
  const out = { topics: {}, sources: [] };
  for (const [key, topic] of Object.entries(TOPICS)) {
    const results = await Promise.allSettled(topic.feeds.map(([name, q]) => fetchFeed(name, q)));
    const byTitle = new Map();
    results.forEach((r, i) => {
      const [name] = topic.feeds[i];
      out.sources.push(r.status === 'fulfilled'
        ? { name: `${topic.name}: ${name}`, ok: true, count: r.value.length }
        : { name: `${topic.name}: ${name}`, ok: false, count: 0, error: String(r.reason?.message || r.reason) });
      if (r.status !== 'fulfilled') return;
      for (const a of r.value) {
        const k = a.title.toLowerCase();
        if (byTitle.has(k)) continue;
        // Keep news about actual incidents; drop explainers, opinion and marketing pieces.
        if (!topic.relevant(a.title) || NOT_NEWS.test(a.title)) continue;
        const cls = classify(`${a.title}. ${a.summary}`, a.title);
        if (!cls) continue;
        byTitle.set(k, { ...a, id: id(`${key}:${k}`), type: cls.type, locations: locate(`${a.title}. ${a.summary}`), origin: 'news' });
      }
    });
    let items = [...byTitle.values()];
    try { items = clusterNews(items); } catch (err) { console.error('news grouping failed:', err); }
    out.topics[key] = items
      .map((it) => ({
        id: it.id,
        type: it.type,
        title: it.title,
        link: it.link,
        source: it.source,
        published: it.published,
        lastUpdate: it.lastUpdate || it.published,
        sourceCount: it.sourceCount || 1,
        sources: it.sources || null,
        places: (it.locations || []).map((l) => l.name),
        vendor: vendorMatch(it.title, ...(it.sources || []).map((s) => s.title)),
      }))
      .sort((a, b) => b.lastUpdate.localeCompare(a.lastUpdate));
  }
  out.topicNames = Object.fromEntries(Object.entries(TOPICS).map(([k, t]) => [k, t.name]));
  return out;
}

module.exports = { collectNews };
