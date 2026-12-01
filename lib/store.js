// Small JSON store for things the site must remember across restarts: which alerts were already
// sent, recent alerts, service status history and when the last digest went out.
// On Azure App Service (Linux), /home is persistent storage shared by all instances; locally the
// file lives in ./data. Override with DATA_DIR.
const fs = require('fs');
const path = require('path');

const DIR = process.env.DATA_DIR || (process.env.WEBSITE_SITE_NAME ? '/home/data/outage-map' : path.join(__dirname, '..', 'data'));
const FILE = path.join(DIR, 'state.json');

const empty = () => ({ version: 1, seen: {}, baselined: {}, alerts: [], serviceStatus: {}, lastDigest: null, lastTestAt: 0 });
let state = null;

function load() {
  if (state) return state;
  try { state = { ...empty(), ...JSON.parse(fs.readFileSync(FILE, 'utf8')) }; }
  catch { state = empty(); }
  return state;
}

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      fs.mkdirSync(DIR, { recursive: true });
      // Forget "seen" keys after 120 days so the file doesn't grow forever.
      const cutoff = Date.now() - 120 * 864e5;
      for (const [k, t] of Object.entries(state.seen)) if (Date.parse(t) < cutoff) delete state.seen[k];
      state.alerts = state.alerts.slice(-300);
      fs.writeFileSync(`${FILE}.tmp`, JSON.stringify(state));
      fs.renameSync(`${FILE}.tmp`, FILE);
    } catch (err) { console.error('could not save state:', err.message); }
  }, 500);
}

module.exports = { load, save, FILE };
