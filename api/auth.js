// api/auth.js — owner login validated server-side.
// Env: OWNER_EMAILS (comma-separated), OWNER_PASS (password). Nothing secret lives in the client.
const crypto = require('crypto');

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });

  const emails = (process.env.OWNER_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const ownerPass = process.env.OWNER_PASS || '';
  if (!emails.length || !ownerPass) {
    return res.status(503).json({ ok: false, error: 'Auth not configured (OWNER_EMAILS / OWNER_PASS)' });
  }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  body = body || {};
  const email = String(body.email || '').trim().toLowerCase();
  const isOwnerEmail = emails.includes(email);

  // Step 1: no password -> tell the client whether to ask for the owner password
  if (body.pass === undefined) return res.status(200).json({ ok: true, owner: isOwnerEmail });

  // Step 2: verify password
  if (isOwnerEmail && safeEqual(body.pass, ownerPass)) return res.status(200).json({ ok: true, owner: true });
  return res.status(401).json({ ok: false, error: 'invalid' });
};
