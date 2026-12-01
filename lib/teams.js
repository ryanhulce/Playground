// Posting to Microsoft Teams through a Workflows webhook ("Post to a channel when a webhook
// request is received"). Set TEAMS_WEBHOOK_URL to the URL the workflow gives you.
const { UA } = require('./sources');

const url = () => String(process.env.TEAMS_WEBHOOK_URL || '').trim();
// https only (localhost allowed for testing).
const configured = () => /^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)[:/])/.test(url());

// body: Adaptive Card elements; actions: [{ title, url }]
async function postCard({ title, body = [], actions = [] }) {
  if (!configured()) throw new Error('TEAMS_WEBHOOK_URL is not set');
  const card = {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      contentUrl: null,
      content: {
        $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
        type: 'AdaptiveCard',
        version: '1.4',
        msteams: { width: 'Full' },
        body: [{ type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true }, ...body],
        actions: actions.slice(0, 5).map((a) => ({ type: 'Action.OpenUrl', title: a.title, url: a.url })),
      },
    }],
  };
  const res = await fetch(url(), {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': UA },
    body: JSON.stringify(card),
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`Teams webhook returned HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
}

const text = (t, opts = {}) => ({ type: 'TextBlock', text: t, wrap: true, spacing: 'Small', ...opts });

module.exports = { postCard, configured, text };
