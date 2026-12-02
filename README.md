# Outage & Hack Map

A live world map of hacks and websites that are down, built from news reports and public status pages.

![](https://img.shields.io/badge/dependencies-none-brightgreen)

## Run it

Requires Node.js 18 or newer. There is nothing to install.

```bash
npm start
```

Then open http://localhost:3000. The first crawl takes about 10–20 seconds.

| Env var | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `REFRESH_MINUTES` | `10` | How often the server re-crawls sources |
| `MAX_AGE_DAYS` | `7` | Drop reports older than this |

## How it works

1. **Collect** (`lib/sources.js`): every 10 minutes the server pulls
   - Google News RSS searches ("website down", outage, cyberattack, data breach, ransomware, DDoS)
   - security news feeds: BleepingComputer, The Record, The Hacker News, SecurityWeek, Dark Reading, The Register
   - Statuspage-powered status pages: Cloudflare, DigitalOcean, GitHub, Discord, Reddit, OpenAI, Atlassian, Zoom, Dropbox, Twilio, Vercel, Linode. Cloudflare's per-datacenter components are mapped straight to their city.
2. **Classify** (`lib/extract.js`): keyword rules tag each headline as a **hack** (breach, ransomware, DDoS, …) or an **outage** (down, offline, disruption, …). Outages must mention something online, so weather-related power cuts are skipped. Everything else is thrown away.
3. **Geolocate** (`lib/extract.js` and `lib/gazetteer.js`): place names, demonyms ("Danish", "Japanese"), US states, continents, cloud regions (`us-east-1` → Ashburn) and datacenter codes (`NYC3`) are matched against a built-in gazetteer. Demonyms that describe the *attacker* ("Russian-linked hackers", "pro-Iranian") are ignored, so the pin lands on the victim.
4. **Serve** (`server.js`): `GET /api/incidents` returns the deduplicated list; `POST /api/refresh` forces a re-crawl. The UI in `public/` uses Leaflet, which is bundled in `public/vendor/`, with OpenStreetMap tiles (no API key; darkened with a CSS filter, with a Dark/Light switch in the top-right).

Reports with no recognisable place are listed under "Global / location unknown" in the sidebar.

## Situation bar

A strip under the header on every tab sums up whether anything needs attention right now: **✅ All clear**, **👀 Worth watching** or **⛔ Action needed**. It's followed by clickable items such as a major outage on the Services board, a newly exploited vulnerability in one of your vendors, CISA patch deadlines in the next 7 days, new critical vulnerabilities, a vendor listed by a ransomware group, or ongoing internet outages. It refreshes every 2 minutes. `GET /api/situation` returns the same as JSON.

## On phones

On narrow screens:
- the tabs move to a bar at the bottom;
- each tab's filters are behind a **⚙ Filters** button;
- the map fills the screen, and its news list is a panel you swipe or tap up (tapping a story lowers it and flies to the pin).

## Map features

- **Pulsing rings** mark places with a report in the last 6 hours (turned off if your device asks for reduced motion).
- **Internet outages shade the whole country** (brighter when ongoing); click it for details. Places too small for the boundary data keep a dot.
- **Replay:** the control at the bottom-left of the map plays (▶) or scrubs through the selected period (24 h, 3 days or 7 days). At each moment it shows what was being reported in the preceding 24 hours, and the news list and counts follow. Drag to the end to return to **Live**. Replay goes back as far as the news searches do, which is about 2–3 days.

Country and state boundaries are from Natural Earth (public domain), bundled in `public/vendor/geo/` via `world-atlas` and `us-atlas`.

## Map view filtering

When you zoom in or pan, the sidebar list and the counts at the top only include stories whose pins are in view. Stories without a location are hidden while zoomed in, with a note saying how many. **🌍 Reset** returns to the world view.

## Grouped news

Headlines about the same event are grouped into one incident on the Map, so one big outage doesn't fill the list 40 times. The incident shows a **📰 N headlines · N outlets** tag; click it to see every outlet's story. It also shows when the event was first and most recently reported.

How it works (`lib/cluster.js`):
- Headlines are compared by their distinctive words. "NSA", "iCloud" or "Equinor" count for much more than common words like "down" or "outage", and aliases such as "National Security Agency" → "NSA" are treated as the same.
- Headlines about different organisations or places are kept apart, even if they're worded alike.
- Template headlines with one per victim (law-firm breach notices, "X Ransomware Attack by Y" leak-site posts) are never grouped.
- Follow-up coverage about the same organisation within 3 days ("Apple restores services…") joins the main story.

`CLUSTER_SIMILARITY` (default 0.3) controls how similar headlines must be to group. Higher is stricter.

## Vendor advisories

The Vulnerabilities tab includes a **Vendor advisories** section, read straight from the vendors and usually ahead of NVD and CISA:

- **Cisco** PSIRT advisories (severity added from NVD where available)
- **Fortinet** PSIRT advisories (CVSS from the advisory)
- **Palo Alto Networks** security advisories (severity and score from Palo Alto)
- **Ivanti** monthly security updates
- **Microsoft** Patch Tuesday, one entry per month listing Microsoft's own Critical-rated and exploited CVEs. Click it to expand.

F5 has no public advisory feed; its CVEs reach NVD the same day and appear under "not yet exploited". An advisory is flagged **Exploited** if any of its CVEs is on CISA's KEV list. `ADVISORY_DAYS` (default 30) sets the look-back.

## Measured internet outages

Purple pins on the map are internet outages **measured** by network monitoring, not taken from headlines:

- **IODA** (Georgia Tech) detects country-level disruptions from internet routing (BGP), active probing and background "darknet" traffic. It needs no setup.
  Only **significant** IODA outages are shown: two or more independent measurements agree (e.g. routing *and* traffic) with a score of 3,000+, a single measurement scoring 20,000+ that lasts under 3 days, or any score of 50,000+. This hides the many brief, low-level blips IODA flags, which typically cuts ~100 countries to ~10. Set `IODA_SHOW_ALL=1` to show everything.
- **Cloudflare Radar** lists confirmed outages with a cause (power outage, cable cut, government shutdown, …) and the networks affected. It needs a free API token:
  1. Sign in at dash.cloudflare.com (a free account is fine) and go to **My Profile → API Tokens → Create Token → Create Custom Token**.
  2. Add the permission **Account → Radar → Read**, then create the token and copy it.
  3. In Azure, go to your Web App → **Settings → Environment variables**, add `CLOUDFLARE_API_TOKEN` with the token as its value, and save. The app restarts.

  To run locally instead:
  ```bash
  CLOUDFLARE_API_TOKEN=your-token npm start
  ```

Without a token, Cloudflare Radar shows as "off" in the map's Sources list and everything else works. `INTERNET_LOOKBACK_HOURS` (default 72) sets how far back to look.

## Teams alerts and morning digest

The site watches for new events about **your vendors** (the default "Your vendors" list on the Vulnerabilities tab, or `ALERT_VENDORS`) and shows them under the **🔔 bell** on every tab. With Teams connected it also posts them to a channel:

- ⚠️ a vulnerability in your vendor's product is newly confirmed as exploited (CISA KEV)
- 🔴 new critical (CVSS 9+) vulnerabilities, grouped per vendor ("F5: 12 new critical vulnerabilities")
- 🛡️ a critical or exploited vendor advisory (Cisco, Fortinet, Palo Alto, Ivanti, Microsoft Patch Tuesday)
- 🟥 a service on the Services board turns red (major outage), and ✅ when it recovers
- 🚨 one of your vendors is listed on a ransomware leak site; 🩺 a CISA medical-device advisory; ⚠️ an FDA Class I recall

New alerts from each check are batched into one Teams message. The site remembers what it has sent, so nothing repeats across restarts. The first time it runs it quietly records everything already present, so turning it on doesn't flood the channel.

The **morning digest** is one message a day summarising the last 24 hours: services with problems, newly exploited and critical vulnerabilities for your vendors, critical vendor advisories, healthcare vendor alerts and ransomware volume, significant internet outages, and the top healthcare and IT news. You can view the same digest any time at `/digest`.

**Set up (about 5 minutes):**
1. In Teams, go to the channel you want, then **⋯ (More options) → Workflows**, and choose the template **"Send webhook alerts to a channel"** (it may be called "Post to a channel when a webhook request is received"). Confirm the team and channel, then copy the **URL** it gives you.
2. In Azure, go to your Web App → **Settings → Environment variables → App settings** and add:
   - `TEAMS_WEBHOOK_URL`: the URL from step 1 (treat it like a password: anyone with it can post to the channel)
   - optional `DIGEST_TZ`: your time zone, e.g. `America/Chicago` (default `America/New_York`)
   - optional `DIGEST_HOUR`: hour for the digest, 0–23 (default `7`)
   - optional `ALERT_VENDORS`: your own vendor list, e.g. `cisco,f5,paloalto,microsoft,epic,vmware` (keys as on the Vulnerabilities tab)
3. Click **Apply**, then **Confirm**. The app restarts.
4. Open the site, click **🔔**, then **Send test message**. A confirmation card should appear in the channel.
5. In Azure, check **Settings → Configuration → General settings → Always On** is **On**. Without it, Azure puts the app to sleep when nobody is visiting, and alerts and the digest stop. Always On needs the Basic plan or higher.

What the site remembers is stored in `/home/data/outage-map/state.json` on Azure (persistent storage), or `./data/` locally (`DATA_DIR` overrides).

## News tab

Open **📰 News**, or go to `/#news`. Use the toggle to switch between:

- **🏥 Healthcare:** hospital and health-system cyberattacks, EHR/IT outages and diversions, health-data breaches and health-IT vendor news.
- **💻 IT & Security:** major outages (including Downdetector and ThousandEyes coverage), cloud and platform outages, exploited vulnerabilities, and ransomware and cyberattacks.

Headlines about the same event are grouped, opinion and explainer pieces are filtered out, and stories about vendors on your Services board are flagged. The topic you choose is remembered.

## Healthcare tab

Open **🏥 Healthcare**, or go to `/#health`. It refreshes hourly:

- **Ransomware leak-site posts** (ransomware.live): healthcare organisations that ransomware gangs claim to have attacked, usually days before the news. Victims in any sector that match your vendors are included and flagged. The side panel shows the most active groups.
- **HHS breach reports**: the newest 100 breaches affecting 500+ people from the HHS Office for Civil Rights portal, filterable by state. A **map by state** shades each state by number of reports or people affected; hover for details, click a state to filter the table. HHS publishes them about 4–6 weeks after they're reported.
- **Medical-device security advisories**: CISA's ICSMA advisories, read from CISA's official CSAF repository on GitHub. Re-issued advisories show their update date.
- **FDA**: Class I medical-device recalls (openFDA) and MedWatch safety alerts.
- **⚠ Vendor alerts**: when a vendor on your Services board (Healthcare, Network & Security, Data Center & IT Ops or Cloud) appears in any of these sources. Those Services cards also show the alert.

`HEALTHCARE_DAYS` (default 90) sets the look-back. The HHS portal has no data feed, so the site opens its "View HIPAA Breach Reports" page the same way a browser does. If HHS changes the page, that source shows as failed under **Sources** and the rest keeps working.

## Vulnerabilities tab

Open **🛡 Vulnerabilities**, or go to `/#vulns`. It shows:

- **Confirmed exploited:** vulnerabilities on CISA's Known Exploited Vulnerabilities (KEV) list, added in the last 7, 30 or 90 days. Each shows its **CVSS** severity score and **EPSS** score (the estimated chance it will be exploited in the next 30 days), both from NVD and FIRST.org. It also shows whether the vulnerability is linked to ransomware, CISA's patch deadline for U.S. federal agencies, and links to the vendor advisories.
- **Not yet exploited:** newly published vulnerabilities at **Critical 9+** (last 14 days) or **High 7+** (last 7 days), as an early warning. Brand-new CVEs often only have the vendor's own score for the first days (marked *), so the newest 7 days are scanned in full rather than relying on NVD's severity filter. Each also shows CISA's early assessment of exploitation (none / proof-of-concept / exploited) and its EPSS score. Use **All / Exploited / Not yet** to choose what to show.
- **Your vendors:** a filter based on the vendors in the Services tab. Change it with **⚙ Edit list**; the list is saved in your browser. **By vendor** in the side panel shows counts; click one to filter.

Services cards show "⚠ N exploited vulnerabilities (30d)" for their vendor and link to this tab.

The data refreshes every hour (`VULN_REFRESH_MINUTES`). `KEV_DAYS` (default 90, max 120), `NVD_CRITICAL_DAYS` (default 14) and `NVD_FRESH_DAYS` (default 7) control the look-back. NVD limits requests without an API key. A free key from nvd.nist.gov/developers set as `NVD_API_KEY` is optional; the site works without one.

## Services tab

Open the **📊 Services** tab, or go to `/#services`, for a health board covering about 120 services: Apple, Microsoft 365, Google, Meta, AWS, Azure, Google Cloud, major US banks and payment apps, healthcare vendors (EHR, PACS and imaging, clinical systems, payers, pharmacy and claims), network and security vendors (Infoblox, F5, Cisco, Palo Alto, Fortinet, Zscaler, Okta…), data center and IT ops vendors (VMware, Cisco Servers/UCS, Dell, HPE, Pure Storage, NetApp, Rubrik, Veeam, Nutanix, ServiceNow…), carriers and ISPs, streaming and gaming services. Each service card combines:

- **Official status** where it can be read automatically: Apple System Status, the Azure status feed, AWS Health, Google Cloud and Workspace dashboards, Slack, and Statuspage sites (GitHub, Cloudflare, Zoom, Discord, OpenAI, Coinbase, Robinhood, Square, Epic Games, Roblox, Infoblox, F5, Duo, Palo Alto, Akamai, Rubrik, Cisco Intersight, HPE GreenLake Compute Ops, …).
- **News signals**: recent outage stories that mention the service, and any Downdetector report counts quoted in them ("Downdetector shows 12,000 reports").
- Links to the official status page, Downdetector (for consumer services) and the ThousandEyes outage map.

Services that need attention (a problem, a vulnerability or a healthcare alert) are shown as full cards. Everything else is a compact chip; click one to open its details.

Cards also show a 🛡 count of **security news** from the last 7 days (vulnerabilities, exploits, breaches). It's listed when you open the card and doesn't change the outage status, unless the story says the service itself is down. Planned maintenance and security advisories on official status pages don't count as problems either.

A service turns **Major outage** when its official page says so, or when there are 3 or more outage stories in 6 hours or 5,000 or more Downdetector reports. It shows **Issues reported** for smaller signals. Services with no official feed and no news show **No reports**.

Most healthcare vendors (Epic, Oracle Health, Fujifilm, Change Healthcare, …) only publish status to customers behind a login, so their cards rely on news coverage. If your organization has access to a vendor's status feed or API, add it as an official source in `lib/services.js`. A **Hospitals & health systems** feed in the side panel tracks cyberattacks, EHR/IT outages and ambulance diversions.

Downdetector and ThousandEyes don't offer free public APIs, and Downdetector blocks scraping. So this tab uses news coverage that cites them, plus links to their live pages. If you have a paid Downdetector Enterprise or ThousandEyes API account, add it as an `OFFICIAL` source type in `lib/services.js`.

`GET /api/services` returns the board as JSON. To add a service, add a row to `CATALOG` in `lib/services.js`.

## Adding sources

- An RSS or Atom feed: add `{ name, url }` to `NEWS_FEEDS`.
- A Statuspage status page (any site with `/api/v2/summary.json`): add `{ name, base }` to `STATUS_PAGES`.
- More places: add rows to `lib/gazetteer.js`.

## Limitations

Location is inferred from headline text, so it's approximate. It is usually the country or city named in the story, which may be the company's home rather than where users were affected. Keyword classification will sometimes misfire.

## Versioning

The footer shows the version and release date from `package.json`, plus when the server last started. On Azure, that's your last deploy or restart. To release a new version, update `"version"` and `"releaseDate"` in `package.json` and add an entry to `lib/changelog.js` before deploying. `GET /api/version` returns the same information as JSON.

Click the version number in the footer to see the version history. It lives in `lib/changelog.js`: add each new release at the top of that file.
