// HireVerity server: careers platform + trust stack (Verity Check, Verity Registry, Fraud Blacklist)
const path = require('path');
const express = require('express');
const { all, get, run } = require('./db');
const U = require('./util');
const { atsScore } = require('./ats');
const OTP = require('./otp');
const GOOGLE = require('./google-auth');
const XRAY = require('./xray');
const RINGS = require('./rings');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // behind Render's / any reverse proxy: real client IP + https detection
app.use(express.json({ limit: '25mb' }));
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  });
  next();
});

// CSRF protection for every state-changing API call:
// 1) a browser Origin header, when present, must match this host, and
// 2) the request must carry the custom X-HV header, which cross-site forms cannot set
//    (and cross-origin scripts cannot send without a CORS preflight we never approve).
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  const origin = req.headers.origin;
  if (origin) {
    let ok = false;
    try { ok = new URL(origin).host === host; } catch { ok = false; }
    if (!ok) return res.status(403).json({ error: 'Cross-site request blocked.' });
  }
  if (req.headers['x-hv'] !== '1') return res.status(403).json({ error: 'Request blocked (missing CSRF header).' });
  next();
});

// ---------- auth ----------
function parseCookies(req) {
  const out = Object.create(null);
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
    catch { /* A malformed cookie does not affect the other cookies. */ }
  }
  return out;
}
app.use((req, res, next) => {
  const sid = parseCookies(req).hv_sid;
  if (sid) {
    const s = get('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?', sid);
    if (s) req.user = s;
  }
  next();
});
const need = (...roles) => (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: 'Please log in first.' });
  if (roles.length && !roles.includes(req.user.role)) return res.status(403).json({ error: 'Not allowed for your account type.' });
  next();
};
// Logged in AND has proven ownership of their email address
const needVerified = (...roles) => (req, res, next) => need(...roles)(req, res, () => {
  if (!req.user.email_verified && req.user.role !== 'admin') return res.status(403).json({ error: 'Verify your email address first (Dashboard → “Verify email”).', code: 'EMAIL_UNVERIFIED' });
  next();
});
const companyOf = (userId) => get('SELECT * FROM companies WHERE owner_user_id=?', userId);
const publicUser = (u) => u && ({
  id: u.id, role: u.role, name: u.name, email: u.email, phone: u.phone, location: u.location, headline: u.headline,
  skills: u.skills, experience_years: u.experience_years, notice_period: u.notice_period, resume_text: u.resume_text,
  salary_expectation: u.salary_expectation, salary_visibility: u.salary_visibility, job_alerts: !!u.job_alerts,
  email_verified: !!u.email_verified, google_connected: !!u.google_sub,
});
function startSession(req, res, userId) {
  const t = U.token(32);
  run('INSERT INTO sessions (token, user_id) VALUES (?,?)', t, userId);
  res.cookie('hv_sid', t, { httpOnly: true, path: '/', sameSite: 'lax', maxAge: 14 * 86400e3, secure: req.secure });
}

// simple in-memory rate limiter
const buckets = new Map();
const limit = (key, max, windowMs) => (req, res, next) => {
  const k = `${key}:${req.ip}`;
  const now = Date.now();
  const b = (buckets.get(k) || []).filter((t) => now - t < windowMs);
  if (b.length >= max) return res.status(429).json({ error: 'Too many requests. Please wait a few minutes.' });
  b.push(now); buckets.set(k, b); next();
};

const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });
const str = (v, max = 5000) => (v === undefined || v === null ? '' : String(v).trim().slice(0, max));
const emailOk = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

GOOGLE.googleAuth(app, { parseCookies, startSession, bad, limit, wrap, emailOk });

app.post('/api/auth/register', limit('reg', 20, 3600e3), wrap(async (req, res) => {
  const b = req.body || {};
  const role = b.role === 'employer' ? 'employer' : 'candidate';
  const name = str(b.name, 120); const email = U.normEmail(b.email); const password = String(b.password || '');
  if (!name || !emailOk(email)) return bad(res, 'Name and a valid email are required.');
  if (password.length < 8) return bad(res, 'Password must be at least 8 characters.');
  if (!b.consent) return bad(res, 'Please accept the Terms and data-processing consent (DPDP Act 2023).');
  if (get('SELECT id FROM users WHERE email=?', email)) return bad(res, 'An account with this email already exists.');
  if (role === 'employer' && !str(b.companyName)) return bad(res, 'Registered company name is required.');
  const r = run(`INSERT INTO users (role,name,email,phone,password_hash,location,job_alerts,dpdp_consent_at) VALUES (?,?,?,?,?,?,?,datetime('now'))`,
    role, name, email, str(b.phone, 20), U.hashPassword(password), str(b.location, 120), b.jobAlerts ? 1 : 0);
  const userId = Number(r.lastInsertRowid);
  if (role === 'employer') {
    run('INSERT INTO companies (owner_user_id,name,website,email_domain,reg_type,reg_id,description) VALUES (?,?,?,?,?,?,?)',
      userId, str(b.companyName, 160), str(b.website, 200), U.domainOf(email), str(b.regType, 80), str(b.regId, 40).toUpperCase(), str(b.companyDescription, 2000));
  }
  startSession(req, res, userId);
  let otp = null;
  try { otp = await OTP.issue(email, 'verify_email'); } catch (e) { otp = { error: e.message }; }
  res.json({ ok: true, role, otp });
}));

// ---- email ownership (OTP) ----
app.post('/api/auth/email/send', need(), limit('otp', 15, 3600e3), wrap(async (req, res) => {
  if (req.user.email_verified) return res.json({ ok: true, already: true });
  res.json({ ok: true, ...(await OTP.issue(req.user.email, 'verify_email')) });
}));
app.post('/api/auth/email/verify', need(), limit('otpv', 30, 3600e3), (req, res) => {
  if (!OTP.consume(req.user.email, 'verify_email', req.body?.code)) return bad(res, 'Wrong or expired code.');
  run('UPDATE users SET email_verified=1 WHERE id=?', req.user.id);
  res.json({ ok: true });
});

// ---- password reset (OTP to the account email) ----
app.post('/api/auth/reset/request', limit('reset', 10, 3600e3), wrap(async (req, res) => {
  const email = U.normEmail(req.body?.email);
  const u = get('SELECT id FROM users WHERE email=?', email);
  if (!emailOk(email)) return bad(res, 'Enter a valid email.');
  if (!OTP.mailerConfigured() && !OTP.demoMode()) return bad(res, 'Email delivery is unavailable. Try again later.', 503);
  // Keep the public reply the same across addresses, even if a provider rejects delivery.
  let otp;
  if (u) {
    try { otp = await OTP.issue(email, 'reset_password'); }
    catch (error) {
      if (error.code !== 'EMAIL_DELIVERY_UNAVAILABLE' && error.status !== 429) throw error;
    }
  }
  res.json({ ok: true, message: 'If an account exists for this email, check your inbox for a reset code.', ...(otp?.demo_code ? { demo_code: otp.demo_code, demo: true } : {}) });
}));
app.post('/api/auth/reset', limit('resetv', 20, 3600e3), (req, res) => {
  const email = U.normEmail(req.body?.email);
  const password = String(req.body?.password || '');
  if (password.length < 8) return bad(res, 'Password must be at least 8 characters.');
  const u = get('SELECT id FROM users WHERE email=?', email);
  if (!u || !OTP.consume(email, 'reset_password', req.body?.code)) return bad(res, 'Wrong or expired code.');
  run('UPDATE users SET password_hash=?, email_verified=1 WHERE id=?', U.hashPassword(password), u.id);
  run('DELETE FROM sessions WHERE user_id=?', u.id); // log out everywhere
  res.json({ ok: true });
});

app.post('/api/auth/login', limit('login', 30, 900e3), (req, res) => {
  const email = U.normEmail(req.body?.email);
  const u = get('SELECT * FROM users WHERE email=?', email);
  if (!u || !U.verifyPassword(String(req.body?.password || ''), u.password_hash)) return bad(res, 'Wrong email or password.', 401);
  startSession(req, res, u.id);
  res.json({ ok: true, role: u.role });
});
app.post('/api/auth/logout', (req, res) => {
  const sid = parseCookies(req).hv_sid;
  if (sid) run('DELETE FROM sessions WHERE token=?', sid);
  res.setHeader('Set-Cookie', 'hv_sid=; HttpOnly; Path=/; Max-Age=0');
  res.json({ ok: true });
});
app.get('/api/auth/me', (req, res) => {
  if (!req.user) return res.json({ user: null });
  res.json({ user: publicUser(req.user), company: req.user.role === 'employer' ? companyOf(req.user.id) : null });
});

app.put('/api/me/profile', need('candidate', 'employer'), (req, res) => {
  const b = req.body || {};
  const vis = ['hidden', 'band', 'exact'].includes(b.salary_visibility) ? b.salary_visibility : 'hidden';
  run(`UPDATE users SET name=?, phone=?, location=?, headline=?, skills=?, experience_years=?, notice_period=?, resume_text=?,
       salary_expectation=?, salary_visibility=?, job_alerts=? WHERE id=?`,
  str(b.name, 120) || req.user.name, str(b.phone, 20), str(b.location, 120), str(b.headline, 200), str(b.skills, 1000),
  Number(b.experience_years) || 0, str(b.notice_period, 20), str(b.resume_text, 20000),
  Number(b.salary_expectation) || null, vis, b.job_alerts ? 1 : 0, req.user.id);
  if (req.user.role === 'employer' && b.company) {
    const c = companyOf(req.user.id);
    // editing identity details sends a verified company back to review
    const changed = c && (str(b.company.name) !== c.name || str(b.company.reg_id).toUpperCase() !== (c.reg_id || ''));
    run('UPDATE companies SET name=?, website=?, reg_type=?, reg_id=?, description=?, status=? WHERE owner_user_id=?',
      str(b.company.name, 160) || c.name, str(b.company.website, 200), str(b.company.reg_type, 80), str(b.company.reg_id, 40).toUpperCase(),
      str(b.company.description, 2000), changed ? 'pending' : c.status, req.user.id);
  }
  res.json({ ok: true });
});

// ---------- jobs ----------
const jobRow = (j) => ({ ...j, knockout: JSON.parse(j.knockout || '[]'), company_verified: j.company_status === 'verified' });

app.get('/api/jobs', (req, res) => {
  const q = req.query;
  const where = ["j.status='open'", "c.status!='rejected'"]; const p = [];
  if (q.q) { where.push('(j.title LIKE ? OR j.skills LIKE ? OR c.name LIKE ? OR j.description LIKE ?)'); const t = `%${q.q}%`; p.push(t, t, t, t); }
  if (q.location) { where.push('j.location LIKE ?'); p.push(`%${q.location}%`); }
  if (q.work_mode) { where.push('j.work_mode=?'); p.push(q.work_mode); }
  if (q.job_type) { where.push('j.job_type=?'); p.push(q.job_type); }
  if (q.notice && q.notice !== 'any') { where.push("(j.notice_period=? OR j.notice_period='any' OR j.notice_period IS NULL)"); p.push(q.notice); }
  if (q.min_salary) { where.push('j.salary_max >= ?'); p.push(Number(q.min_salary)); }
  if (q.max_exp) { where.push('j.experience_min <= ?'); p.push(Number(q.max_exp)); }
  if (q.verified === '1') where.push("c.status='verified'");
  const order = q.sort === 'salary' ? 'j.salary_max DESC' : 'j.created_at DESC';
  const rows = all(`SELECT j.*, c.name AS company_name, c.status AS company_status,
    (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) AS applicants
    FROM jobs j JOIN companies c ON c.id=j.company_id WHERE ${where.join(' AND ')} ORDER BY ${order} LIMIT 200`, ...p);
  const saved = req.user ? new Set(all('SELECT job_id FROM saved_jobs WHERE user_id=?', req.user.id).map((r) => r.job_id)) : new Set();
  res.json({ jobs: rows.map((j) => ({ ...jobRow(j), saved: saved.has(j.id) })) });
});

app.get('/api/jobs/:id', (req, res) => {
  const j = get(`SELECT j.*, c.name AS company_name, c.status AS company_status, c.website AS company_website, c.description AS company_description,
    c.email_domain AS company_domain FROM jobs j JOIN companies c ON c.id=j.company_id WHERE j.id=?`, Number(req.params.id));
  if (!j) return bad(res, 'Job not found', 404);
  const applied = req.user ? get('SELECT status, created_at FROM applications WHERE job_id=? AND candidate_id=?', j.id, req.user.id) : null;
  const similar = all(`SELECT j.id, j.title, j.location, c.name AS company_name FROM jobs j JOIN companies c ON c.id=j.company_id
    WHERE j.status='open' AND j.id!=? AND (j.title LIKE ? OR j.skills LIKE ?) LIMIT 4`, j.id, `%${j.title.split(' ')[0]}%`, `%${(j.skills || '').split(',')[0]}%`);
  res.json({ job: jobRow(j), applied, similar });
});

app.post('/api/jobs', needVerified('employer'), (req, res) => {
  const c = companyOf(req.user.id);
  if (!c) return bad(res, 'No company profile found.');
  if (c.status === 'rejected') return bad(res, 'Your company verification was rejected. Contact support.');
  const active = get("SELECT COUNT(*) n FROM jobs WHERE company_id=? AND status='open'", c.id).n;
  if (c.status !== 'verified' && active >= 3) return bad(res, 'Unverified employers can keep 3 open jobs. Get verified to post more.');
  const b = req.body || {};
  if (!str(b.title)) return bad(res, 'Job title is required.');
  const knock = (Array.isArray(b.knockout) ? b.knockout : []).slice(0, 5)
    .map((k) => ({ q: str(k.q, 200), expected: k.expected === 'no' ? 'no' : 'yes' })).filter((k) => k.q);
  const r = run(`INSERT INTO jobs (company_id,title,location,work_mode,job_type,salary_min,salary_max,experience_min,notice_period,skills,description,knockout)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, c.id, str(b.title, 140), str(b.location, 120), str(b.work_mode, 20) || 'onsite',
  str(b.job_type, 20) || 'full-time', Number(b.salary_min) || null, Number(b.salary_max) || null, Number(b.experience_min) || 0,
  str(b.notice_period, 20) || 'any', str(b.skills, 500), str(b.description, 8000), JSON.stringify(knock));
  res.json({ ok: true, id: Number(r.lastInsertRowid) });
});

app.put('/api/jobs/:id/status', need('employer'), (req, res) => {
  const c = companyOf(req.user.id);
  const j = get('SELECT * FROM jobs WHERE id=? AND company_id=?', Number(req.params.id), c?.id);
  if (!j) return bad(res, 'Job not found', 404);
  run('UPDATE jobs SET status=? WHERE id=?', req.body?.status === 'closed' ? 'closed' : 'open', j.id);
  res.json({ ok: true });
});

app.post('/api/jobs/:id/save', need('candidate'), (req, res) => {
  const id = Number(req.params.id);
  if (get('SELECT 1 x FROM saved_jobs WHERE user_id=? AND job_id=?', req.user.id, id)) {
    run('DELETE FROM saved_jobs WHERE user_id=? AND job_id=?', req.user.id, id); return res.json({ saved: false });
  }
  run('INSERT INTO saved_jobs VALUES (?,?)', req.user.id, id); res.json({ saved: true });
});

app.post('/api/jobs/:id/apply', need('candidate'), (req, res) => {
  const j = get("SELECT * FROM jobs WHERE id=? AND status='open'", Number(req.params.id));
  if (!j) return bad(res, 'This job is closed or does not exist.', 404);
  if (!req.body?.consent) return bad(res, 'Please confirm consent to share your profile with this employer.');
  if (get('SELECT 1 x FROM applications WHERE job_id=? AND candidate_id=?', j.id, req.user.id)) return bad(res, 'You already applied to this job.');
  const ko = JSON.parse(j.knockout || '[]');
  const answers = (Array.isArray(req.body.answers) ? req.body.answers : []).map((a) => (a === 'no' ? 'no' : 'yes'));
  const passed = ko.every((k, i) => (answers[i] || 'yes') === k.expected) ? 1 : 0;
  run("INSERT INTO applications (job_id,candidate_id,answers,knockout_passed,consent_at) VALUES (?,?,?,?,datetime('now'))",
    j.id, req.user.id, JSON.stringify(answers), passed);
  res.json({ ok: true });
});

app.get('/api/me/applications', need('candidate'), (req, res) => {
  res.json({
    applications: all(`SELECT a.id, a.status, a.created_at, a.updated_at, j.id AS job_id, j.title, j.location, c.name AS company_name, c.status AS company_status
      FROM applications a JOIN jobs j ON j.id=a.job_id JOIN companies c ON c.id=j.company_id WHERE a.candidate_id=? ORDER BY a.id DESC`, req.user.id),
    saved: all(`SELECT j.id, j.title, j.location, c.name AS company_name FROM saved_jobs s JOIN jobs j ON j.id=s.job_id JOIN companies c ON c.id=j.company_id WHERE s.user_id=?`, req.user.id),
  });
});
app.post('/api/applications/:id/withdraw', need('candidate'), (req, res) => {
  run("UPDATE applications SET status='withdrawn', updated_at=datetime('now') WHERE id=? AND candidate_id=?", Number(req.params.id), req.user.id);
  res.json({ ok: true });
});

app.get('/api/employer/jobs', need('employer'), (req, res) => {
  const c = companyOf(req.user.id);
  res.json({
    jobs: all(`SELECT j.*, (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) AS applicants,
      (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id AND a.status='applied') AS new_applicants
      FROM jobs j WHERE company_id=? ORDER BY id DESC`, c?.id).map(jobRow),
  });
});

const STAGES = ['applied', 'screening', 'interview', 'offer', 'hired', 'rejected'];
app.get('/api/employer/jobs/:id/applicants', need('employer'), (req, res) => {
  const c = companyOf(req.user.id);
  const j = get('SELECT * FROM jobs WHERE id=? AND company_id=?', Number(req.params.id), c?.id);
  if (!j) return bad(res, 'Job not found', 404);
  const jobSkills = String(j.skills || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  const rows = all(`SELECT a.*, u.name, u.email, u.phone, u.headline, u.skills, u.experience_years, u.location, u.notice_period, u.resume_text,
      u.salary_expectation, u.salary_visibility FROM applications a JOIN users u ON u.id=a.candidate_id WHERE a.job_id=? AND a.status!='withdrawn'`, j.id);
  res.json({
    job: jobRow(j),
    stages: STAGES,
    applicants: rows.map((r) => {
      const have = String(r.skills || '').toLowerCase();
      const matched = jobSkills.filter((s) => have.includes(s));
      const fit = jobSkills.length ? Math.round((matched.length / jobSkills.length) * 100) : null;
      // Contact details stay hidden until the candidate reaches the interview stage (privacy by default)
      const reveal = ['interview', 'offer', 'hired'].includes(r.status);
      let salary = null;
      if (r.salary_visibility === 'exact') salary = r.salary_expectation ? `₹${Number(r.salary_expectation).toLocaleString('en-IN')}` : null;
      else if (r.salary_visibility === 'band') salary = U.salaryBand(r.salary_expectation);
      return {
        id: r.id, status: r.status, created_at: r.created_at, notes: r.notes, knockout_passed: !!r.knockout_passed, answers: JSON.parse(r.answers || '[]'),
        name: r.name, headline: r.headline, skills: r.skills, experience_years: r.experience_years, location: r.location,
        notice_period: r.notice_period, resume_text: r.resume_text, fit, matched_skills: matched,
        email: reveal ? r.email : U.maskEmail(r.email), phone: reveal ? r.phone : (r.phone ? '••••••' + String(r.phone).slice(-2) : ''),
        contact_revealed: reveal, salary_expectation: salary ?? 'Hidden by candidate',
      };
    }).sort((a, b) => (b.fit ?? 0) - (a.fit ?? 0)),
  });
});

app.put('/api/applications/:id', need('employer'), (req, res) => {
  const c = companyOf(req.user.id);
  const a = get('SELECT a.* FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=? AND j.company_id=?', Number(req.params.id), c?.id);
  if (!a) return bad(res, 'Application not found', 404);
  const status = STAGES.includes(req.body?.status) ? req.body.status : a.status;
  const notes = req.body?.notes !== undefined ? str(req.body.notes, 4000) : a.notes;
  run("UPDATE applications SET status=?, notes=?, updated_at=datetime('now') WHERE id=?", status, notes, a.id);
  res.json({ ok: true });
});

// ---------- tools, grievances, stats ----------
app.post('/api/tools/ats', limit('ats', 60, 3600e3), (req, res) => {
  const resume = str(req.body?.resume, 30000);
  if (resume.length < 100) return bad(res, 'Paste your full resume text (at least 100 characters).');
  res.json(atsScore(resume, str(req.body?.jd, 20000)));
});

app.post('/api/grievances', limit('griev', 10, 3600e3), (req, res) => {
  const b = req.body || {};
  if (!str(b.name) || !emailOk(U.normEmail(b.email)) || str(b.description).length < 20) return bad(res, 'Name, valid email and a description (20+ chars) are required.');
  const ticket = `GRV-${U.randomCode(2, 4)}`;
  run('INSERT INTO grievances (ticket,category,name,email,phone,description) VALUES (?,?,?,?,?,?)',
    ticket, str(b.category, 80) || 'Other', str(b.name, 120), U.normEmail(b.email), str(b.phone, 20), str(b.description, 5000));
  res.json({ ok: true, ticket });
});

app.get('/api/stats', (req, res) => {
  res.json({
    jobs: get("SELECT COUNT(*) n FROM jobs WHERE status='open'").n,
    verified_employers: get("SELECT COUNT(*) n FROM companies WHERE status='verified'").n,
    candidates: get("SELECT COUNT(*) n FROM users WHERE role='candidate'").n,
    offers_registered: get('SELECT COUNT(*) n FROM offers').n,
    checks_run: get('SELECT COUNT(*) n FROM checks').n,
    high_risk_caught: get("SELECT COUNT(*) n FROM checks WHERE verdict='high'").n,
    blacklisted: get("SELECT COUNT(*) n FROM blacklist_reports WHERE status IN ('verified','disputed')").n,
    money_reported_lost: get("SELECT COALESCE(SUM(amount_lost),0) n FROM blacklist_reports WHERE status IN ('verified','disputed')").n,
  });
});

app.get('/api/config', (req, res) => res.json({ demo_otp: OTP.demoMode(), mailer: OTP.mailerConfigured(), google_auth: GOOGLE.configured(), xray_ai: XRAY.aiEnabled(), xray_provider: XRAY.provider(), neo4j: RINGS.neoConfigured() }));

// ---------- Offer X-Ray ----------
app.post('/api/xray', limit('xray', 20, 3600e3), wrap(async (req, res) => {
  const b = req.body || {};
  const pages = (Array.isArray(b.pages) ? b.pages : []).slice(0, 3)
    .map((p) => ({ data: String(p?.data || '').replace(/^data:[^,]+,/, ''), media_type: p?.media_type === 'image/png' ? 'image/png' : 'image/jpeg' }))
    .filter((p) => p.data.length > 100 && p.data.length < 7_000_000);
  const text = str(b.text, 60000);
  if (!pages.length && text.length < 40) return bad(res, 'Upload the letter (PDF or image) or paste its text.');
  const result = await XRAY.xray({ pages, text, fileHash: /^[a-f0-9]{64}$/.test(b.fileHash || '') ? b.fileHash : null, useAi: b.useAi !== false, ringLookup: RINGS.lookup });
  res.json(result);
}));

// ---------- Fraud Ring Radar ----------
app.get('/api/rings', wrap(async (req, res) => { await RINGS.ready(); res.json(RINGS.overview()); }));
app.get('/api/rings/lookup', limit('ringlookup', 120, 3600e3), wrap(async (req, res) => {
  const q = str(req.query.q, 160);
  if (q.length < 4) return bad(res, 'Enter a phone number, UPI ID, email or domain.');
  const isUpi = /^[\w.-]+@[a-z]+$/i.test(q) && !q.includes('.', q.indexOf('@'));
  const ring = await RINGS.lookup({
    phones: /\d{10}/.test(q.replace(/\D/g, '')) ? [q] : [],
    upis: isUpi ? [q] : [],
    emails: q.includes('@') && !isUpi ? [q] : [],
    domains: !q.includes('@') && q.includes('.') ? [q] : [],
  });
  res.json({ ring });
}));
app.post('/api/rings/rebuild', need('admin'), wrap(async (req, res) => { await RINGS.rebuild(); res.json(RINGS.overview()); }));

require('./trust')(app, { need, needVerified, bad, str, limit, companyOf, emailOk, wrap });

app.use('/api', (req, res) => bad(res, 'Not found', 404));
app.use(express.static(path.join(__dirname, '..', 'public'), { extensions: ['html'] }));
app.use((req, res) => res.status(404).sendFile(path.join(__dirname, '..', 'public', '404.html')));
app.use((err, req, res, _next) => {
  console.error(err);
  const status = err.status || 500;
  res.status(status).json({ error: err.type === 'entity.too.large' ? 'File too large (max 10 MB).' : (status < 500 || err.code === 'EMAIL_DELIVERY_UNAVAILABLE') ? err.message : 'Server error' });
});

if (require.main === module) {
  if (!get('SELECT id FROM users LIMIT 1')) require('./seed').seed();
  RINGS.rebuild().catch((e) => console.error('[rings] initial build failed', e));
  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, () => console.log(`HireVerity running on http://localhost:${PORT}`));
}
module.exports = app;
