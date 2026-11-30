const crypto = require('node:crypto');
const { OAuth2Client } = require('google-auth-library');
const { get, run } = require('./db');
const U = require('./util');

const callbackPath = '/api/auth/google/callback';
const cookieName = 'hv_google';
const cookieOptions = { httpOnly: true, sameSite: 'lax', path: '/api/auth/google' };

function config() {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim();
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET?.trim();
  const redirectUri = process.env.GOOGLE_REDIRECT_URI?.trim();
  if (!clientId || !clientSecret || !redirectUri) return null;

  let url;
  try { url = new URL(redirectUri); } catch { return null; }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:')) return null;
  if (url.pathname !== callbackPath || url.search || url.hash || url.username || url.password) return null;
  return { clientId, clientSecret, redirectUri };
}

function safeNext(value) {
  if (typeof value !== 'string' || value.length > 2000 || !value.startsWith('/') || value.startsWith('//')) return '';
  if ([...value].some((ch) => ch === '\\' || ch.charCodeAt(0) <= 32 || ch.charCodeAt(0) === 127)) return '';
  const origin = 'https://hireverity.local';
  try {
    const url = new URL(value, origin);
    if (url.origin === origin && !url.pathname.startsWith('//')) return url.pathname + url.search + url.hash;
  } catch { /* Use the dashboard if the destination is malformed. */ }
  return '';
}

function oauthClient(settings) {
  return new OAuth2Client({ ...settings, transporterOptions: { timeout: 10000 } });
}

function googleAuth(app, { parseCookies, startSession, bad, limit, wrap, emailOk }) {
  app.post('/api/auth/google/start', limit('google-start', 30, 900e3), (req, res) => {
    res.set('Cache-Control', 'no-store');
    const settings = config();
    if (!settings) return bad(res, 'Google sign-in is unavailable.', 503);

    const { intent, consent, jobAlerts, password, next } = req.body || {};
    if (!['login', 'signup', 'link'].includes(intent)) return bad(res, 'Choose a Google sign-in action.');
    if (intent === 'signup' && consent !== true) return bad(res, 'Accept the Terms and data-processing consent to continue.');
    if (intent !== 'link' && req.user) return bad(res, 'Log out of your current account first.', 409);

    const cookies = parseCookies(req);
    if (intent === 'link') {
      if (!req.user || req.user.role === 'admin') return bad(res, 'Log in as a candidate or employer to connect Google.', 403);
      if (req.user.google_sub) return bad(res, 'Google is already connected to this account.', 409);
      if (typeof password !== 'string' || !U.verifyPassword(password, req.user.password_hash)) {
        return bad(res, 'Enter your current HireVerity password.', 401);
      }
    }

    const state = U.token(32);
    const browser = U.token(32);
    const nonce = U.token(32);
    const verifier = U.token(48);
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    run("DELETE FROM google_auth_attempts WHERE expires_at <= datetime('now') OR browser_hash=?",
      U.sha256(cookies[cookieName] || ''));
    run(`INSERT INTO google_auth_attempts (state_hash,browser_hash,intent,next_path,job_alerts,user_id,session_hash,nonce,verifier,expires_at)
      VALUES (?,?,?,?,?,?,?,?,?,datetime('now','+10 minutes'))`,
      U.sha256(state), U.sha256(browser), intent, safeNext(next), jobAlerts === true ? 1 : 0,
      req.user?.id ?? null, intent === 'link' ? U.sha256(cookies.hv_sid) : null, nonce, verifier);
    res.cookie(cookieName, browser, { ...cookieOptions, secure: req.secure, maxAge: 600000 });

    const url = oauthClient(settings).generateAuthUrl({
      response_type: 'code',
      scope: ['openid', 'email', 'profile'],
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    });
    res.json({ url });
  });

  app.get(callbackPath, limit('google-callback', 40, 900e3), wrap(async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const settings = config();
    const cookies = parseCookies(req);
    const { state, code, error } = req.query;
    const attempt = settings && typeof state === 'string' && state.length === 43 && cookies[cookieName]
      ? get(`DELETE FROM google_auth_attempts WHERE state_hash=? AND browser_hash=?
          AND expires_at > datetime('now') RETURNING *`, U.sha256(state), U.sha256(cookies[cookieName]))
      : null;
    if (!attempt) return res.redirect('/login?google_error=expired');

    res.clearCookie(cookieName, { ...cookieOptions, secure: req.secure });
    const isLink = attempt.intent === 'link';
    const isSignup = attempt.intent === 'signup';
    function fail(reason) {
      const query = new URLSearchParams({ google_error: reason });
      if (attempt.next_path && !isLink) query.set('next', attempt.next_path);
      const page = isLink && req.user ? '/dashboard' : isSignup ? '/register' : '/login';
      return res.redirect(`${page}?${query}`);
    }

    if (isLink) {
      if (!req.user || req.user.role === 'admin' || req.user.id !== attempt.user_id ||
          U.sha256(cookies.hv_sid) !== attempt.session_hash) return fail('expired');
    } else if (req.user) {
      return fail('expired');
    }
    if (error) return fail(error === 'access_denied' ? 'cancelled' : 'failed');
    if (typeof code !== 'string' || !code || code.length > 4096) return fail('failed');

    let identity;
    try {
      const client = oauthClient(settings);
      const { tokens } = await client.getToken({ code, codeVerifier: attempt.verifier });
      if (!tokens.id_token) return fail('failed');
      const ticket = await client.verifyIdToken({ idToken: tokens.id_token, audience: settings.clientId });
      identity = ticket.getPayload();
    } catch {
      return fail('failed');
    }
    if (!identity || identity.nonce !== attempt.nonce || typeof identity.sub !== 'string' ||
        !identity.sub || identity.sub.length > 255) return fail('failed');

    const email = U.normEmail(identity.email);
    if (identity.email_verified !== true || email.length > 254 || !emailOk(email)) return fail('email');
    // Google is authoritative for Gmail and managed Workspace addresses.
    const verifiedEmail = email.endsWith('@gmail.com') || Boolean(identity.hd);
    const linked = get('SELECT id, role FROM users WHERE google_sub=?', identity.sub);

    if (isLink) {
      if (email !== req.user.email) return fail('mismatch');
      if (linked && linked.id !== req.user.id) return fail('existing');
      const result = run(`UPDATE users SET google_sub=?, email_verified=CASE WHEN ? THEN 1 ELSE email_verified END
        WHERE id=? AND (google_sub IS NULL OR google_sub=?)`, identity.sub, verifiedEmail ? 1 : 0, req.user.id, identity.sub);
      return result.changes ? res.redirect('/dashboard?google=linked') : fail('existing');
    }

    if (linked) {
      if (linked.role === 'admin') return fail('failed');
      startSession(req, res, linked.id);
      return res.redirect(attempt.next_path || '/dashboard');
    }
    if (get('SELECT id FROM users WHERE email=?', email)) return fail('existing');
    if (!isSignup) return fail('signup');
    if (!verifiedEmail) return fail('email');

    const name = String(identity.name || '').trim().slice(0, 120) || email.split('@')[0];
    const result = run(`INSERT INTO users (role,name,email,password_hash,job_alerts,dpdp_consent_at,email_verified,google_sub)
      VALUES ('candidate',?,?,?, ?,datetime('now'),1,?)`, name, email, 'google-only', attempt.job_alerts, identity.sub);
    startSession(req, res, Number(result.lastInsertRowid));
    return res.redirect(attempt.next_path || '/dashboard');
  }));
}

module.exports = { googleAuth, configured: () => Boolean(config()) };
