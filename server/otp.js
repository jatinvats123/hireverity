// One-time codes for email ownership proof and password reset.
// Resend delivers live email. Local demo mode can show codes without a provider.
const crypto = require('crypto');
const { get, run } = require('./db');
const U = require('./util');

const TTL_MIN = 10;
const MAX_ATTEMPTS = 5;
const MAX_PER_HOUR = 5;
const resendKey = () => process.env.RESEND_API_KEY?.trim();
const sender = () => process.env.MAIL_FROM?.trim();
const mailerConfigured = () => Boolean(resendKey() && sender());
const demoMode = () => {
  if (mailerConfigured() || process.env.NODE_ENV === 'production' || process.env.RENDER) return false;
  if (process.env.DEMO_OTP === '1') return true;
  return process.env.DEMO_OTP !== '0' && !resendKey() && !sender();
};

function deliveryError(message = 'Could not send a verification email. Try again later.') {
  return Object.assign(new Error(message), { status: 503, code: 'EMAIL_DELIVERY_UNAVAILABLE' });
}

async function sendMail(to, subject, text) {
  let res;
  try {
    res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${resendKey()}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: sender(), to: [to], subject, text }),
      signal: AbortSignal.timeout(10000),
      redirect: 'error',
    });
  } catch (err) {
    console.warn('[mail] Resend request failed:', err.name);
    throw deliveryError();
  }
  if (!res.ok) {
    console.warn('[mail] Resend rejected the OTP email with HTTP', res.status);
    throw deliveryError();
  }
}

const PURPOSE_TEXT = {
  verify_email: 'verify your email address on HireVerity',
  reset_password: 'reset your HireVerity password',
  report: 'confirm your scam report on HireVerity',
};

// Returns { sent, demo_code? }. Throws when delivery is unavailable or the request is rate-limited.
async function issue(emailRaw, purpose) {
  const demo = demoMode();
  if (!demo && !mailerConfigured()) throw deliveryError('Email delivery is currently unavailable.');

  const email = U.normEmail(emailRaw);
  const recent = get("SELECT COUNT(*) n FROM otps WHERE email=? AND purpose=? AND created_at > datetime('now','-1 hour')", email, purpose).n;
  if (recent >= MAX_PER_HOUR) { const e = new Error('Too many codes requested for this email. Try again in an hour.'); e.status = 429; throw e; }
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  run('UPDATE otps SET used=1 WHERE email=? AND purpose=? AND used=0', email, purpose); // only the newest code is valid
  const { lastInsertRowid } = run(`INSERT INTO otps (email,purpose,code_hash,expires_at) VALUES (?,?,?,datetime('now', ?))`,
    email, purpose, U.sha256(`${email}:${purpose}:${code}`), `+${TTL_MIN} minutes`);
  if (demo) return { sent: false, demo_code: code, demo: true };

  try {
    await sendMail(email, `Your HireVerity code: ${code}`,
      `Use ${code} to ${PURPOSE_TEXT[purpose] || 'continue'}. It expires in ${TTL_MIN} minutes.\n\nHireVerity will never ask you for money or for this code over phone or WhatsApp.`);
  } catch (err) {
    run('UPDATE otps SET used=1 WHERE id=?', lastInsertRowid);
    throw err;
  }
  return { sent: true };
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
