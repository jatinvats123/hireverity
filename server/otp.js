// One-time codes (email ownership proof) + mail delivery.
// Delivery: if RESEND_API_KEY is set, codes are emailed via Resend (https://resend.com).
// Otherwise the app runs in DEMO OTP mode: the code is logged and returned to the browser
// so the demo works without a mail provider. Set DEMO_OTP=0 to disable that.
const crypto = require('crypto');
const { get, run } = require('./db');
const U = require('./util');

const TTL_MIN = 10;
const MAX_ATTEMPTS = 5;
const MAX_PER_HOUR = 5;
const mailerConfigured = () => !!process.env.RESEND_API_KEY;
const demoMode = () => !mailerConfigured() && process.env.DEMO_OTP !== '0';

async function sendMail(to, subject, text) {
  if (!mailerConfigured()) { console.log(`[mail:demo] to=${to} subject="${subject}"`); return false; }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.MAIL_FROM || 'HireVerity <onboarding@resend.dev>', to: [to], subject, text }),
  });
  if (!res.ok) throw new Error('Could not send email. Try again later.');
  return true;
}

const PURPOSE_TEXT = {
  verify_email: 'verify your email address on HireVerity',
  reset_password: 'reset your HireVerity password',
  report: 'confirm your scam report on HireVerity',
};

// Returns { sent, demo_code? }. Throws a 429-style error when rate-limited.
async function issue(emailRaw, purpose) {
  const email = U.normEmail(emailRaw);
  const recent = get("SELECT COUNT(*) n FROM otps WHERE email=? AND purpose=? AND created_at > datetime('now','-1 hour')", email, purpose).n;
  if (recent >= MAX_PER_HOUR) { const e = new Error('Too many codes requested for this email. Try again in an hour.'); e.status = 429; throw e; }
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  run('UPDATE otps SET used=1 WHERE email=? AND purpose=? AND used=0', email, purpose); // only the newest code is valid
  run(`INSERT INTO otps (email,purpose,code_hash,expires_at) VALUES (?,?,?,datetime('now', ?))`, email, purpose, U.sha256(`${email}:${purpose}:${code}`), `+${TTL_MIN} minutes`);
  const sent = await sendMail(email, `Your HireVerity code: ${code}`,
    `Use ${code} to ${PURPOSE_TEXT[purpose] || 'continue'}. It expires in ${TTL_MIN} minutes.\n\nHireVerity will never ask you for money or for this code over phone or WhatsApp.`);
  return demoMode() ? { sent, demo_code: code, demo: true } : { sent };
}

// Consumes the code if valid. Returns true/false.
function consume(emailRaw, purpose, code) {
  const email = U.normEmail(emailRaw);
  const row = get("SELECT * FROM otps WHERE email=? AND purpose=? AND used=0 AND expires_at > datetime('now') ORDER BY id DESC LIMIT 1", email, purpose);
  if (!row) return false;
  if (row.attempts >= MAX_ATTEMPTS) { run('UPDATE otps SET used=1 WHERE id=?', row.id); return false; }
  const ok = crypto.timingSafeEqual(Buffer.from(row.code_hash), Buffer.from(U.sha256(`${email}:${purpose}:${String(code || '').trim()}`)));
  if (ok) run('UPDATE otps SET used=1 WHERE id=?', row.id);
  else run('UPDATE otps SET attempts=attempts+1 WHERE id=?', row.id);
  return ok;
}

module.exports = { issue, consume, demoMode, mailerConfigured };
