// Trust stack routes: Verity Registry (offer letters), candidate-controlled salary sharing,
// Verity Check (scam checker), evidence-backed Fraud Blacklist, and admin moderation.
const fs = require('fs');
const path = require('path');
const { all, get, run, db, DATA_DIR } = require('./db');
const U = require('./util');
const { analyze, blacklistMatches, FREE_MAIL } = require('./scamEngine');
const { compareWithRegistry } = require('./tamper');
const OTP = require('./otp');
const RINGS = require('./rings');
const modlog = (type, ref, action, from, to, note = '') => run('INSERT INTO moderation_log (subject_type,subject_ref,action,from_status,to_status,public_note) VALUES (?,?,?,?,?,?)', type, ref, action, from || null, to || null, String(note || '').slice(0, 300));

const ALLOWED_MIME = ['application/pdf', 'image/png', 'image/jpeg', 'image/webp', 'text/plain'];
function decodeFile(f) {
  if (!f || !f.base64) return null;
  const buf = Buffer.from(String(f.base64).replace(/^data:[^,]+,/, ''), 'base64');
  if (buf.length > 10 * 1024 * 1024) { const e = new Error('File too large (max 10 MB).'); e.status = 400; throw e; }
  const mime = ALLOWED_MIME.includes(f.mime) ? f.mime : 'application/octet-stream';
  return { buf, sha: U.sha256(buf), size: buf.length, mime, name: String(f.name || 'file').replace(/[^\w.\- ]/g, '_').slice(0, 120) };
}

function letterText(o, companyName) {
  return `OFFER OF EMPLOYMENT
${companyName}
Date: ${o.issue_date}
Dear ${o.candidate_name},
We are pleased to offer you the position of ${o.designation}${o.department ? ` in the ${o.department} department` : ''} at ${companyName}${o.location ? `, based in ${o.location}` : ''}.
Your expected date of joining is ${o.joining_date || 'to be confirmed'}. Your total annual cost to company (CTC) is detailed in the confidential compensation annexure shared with you.
${o.terms || 'This offer is subject to satisfactory background verification and submission of the required documents. We never ask candidates for any payment at any stage of hiring.'}
Please confirm your acceptance before ${o.offer_expiry || 'the date communicated by HR'} through your HireVerity account.
This letter is registered on the HireVerity Registry under ID ${o.doc_id}. Anyone can verify it at /verify?id=${o.doc_id}.
Sincerely,
Human Resources, ${companyName}`;
}
function contentHash(o, companyName) {
  return U.sha256(U.canonical({
    doc_id: o.doc_id, company: companyName, candidate_name: o.candidate_name, candidate_email: U.normEmail(o.candidate_email),
    designation: o.designation, department: o.department || '', location: o.location || '', joining_date: o.joining_date || '',
    ctc: o.ctc || 0, currency: o.currency || 'INR', issue_date: o.issue_date, offer_expiry: o.offer_expiry || '', terms: o.terms || '', version: o.version,
  }));
}
const event = (offerId, type, detail = '') => run('INSERT INTO offer_events (offer_id,type,detail) VALUES (?,?,?)', offerId, type, detail);
const offerWithCo = (docId) => get(`SELECT o.*, c.name AS company_name, c.status AS company_status, c.reg_type, c.reg_id, c.email_domain, c.website
  FROM offers o JOIN companies c ON c.id=o.company_id WHERE o.doc_id=?`, String(docId || '').trim().toUpperCase());

module.exports = function trust(app, { need, needVerified, bad, str, limit, companyOf, emailOk, wrap }) {
  // =================== Verity Registry ===================
  app.post('/api/offers', needVerified('employer'), (req, res) => {
    const c = companyOf(req.user.id);
    if (!c || c.status !== 'verified') return bad(res, 'Only verified employers can issue registry offer letters. Complete company verification first.', 403);
    const b = req.body || {};
    const candidate_email = U.normEmail(b.candidateEmail);
    if (!str(b.candidateName) || !emailOk(candidate_email) || !str(b.designation)) return bad(res, 'Candidate name, email and designation are required.');
    let parent = null;
    if (b.replaceDocId) {
      parent = get("SELECT * FROM offers WHERE doc_id=? AND company_id=? AND status='active'", String(b.replaceDocId).toUpperCase(), c.id);
      if (!parent) return bad(res, 'The letter you are replacing was not found or is not active.');
    }
    const o = {
      doc_id: `HV-${U.randomCode(3, 4)}`, candidate_name: str(b.candidateName, 120), candidate_email, designation: str(b.designation, 120),
      department: str(b.department, 120), location: str(b.location, 120), joining_date: str(b.joiningDate, 20), ctc: Number(b.ctc) || null,
      currency: str(b.currency, 5) || 'INR', offer_expiry: str(b.offerExpiry, 20), terms: str(b.terms, 4000),
      issue_date: new Date().toISOString().slice(0, 10), version: parent ? parent.version + 1 : 1,
    };
    // Duplicate-issuance guard: same candidate already holds an active letter from this company
    const existing = get("SELECT doc_id FROM offers WHERE company_id=? AND candidate_email=? AND status='active'", c.id, candidate_email);
    if (existing && !parent && !b.allowParallel) {
      return res.status(409).json({ error: `This candidate already has an active letter (${existing.doc_id}). Issue a revised version (supersede) instead, or confirm a parallel offer.`, existing: existing.doc_id });
    }
    const hash = contentHash(o, c.name);
    const fp = JSON.stringify(U.fingerprint(letterText(o, c.name), [o.candidate_name]));
    db.exec('BEGIN');
    try {
      const r = run(`INSERT INTO offers (doc_id,company_id,issued_by,candidate_name,candidate_email,designation,department,location,joining_date,ctc,currency,
        offer_expiry,terms,issue_date,version,parent_doc_id,content_hash,fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      o.doc_id, c.id, req.user.id, o.candidate_name, o.candidate_email, o.designation, o.department, o.location, o.joining_date, o.ctc, o.currency,
      o.offer_expiry, o.terms, o.issue_date, o.version, parent?.doc_id || null, hash, fp);
      const id = Number(r.lastInsertRowid);
      event(id, 'issued', `Version ${o.version} issued by ${req.user.name}`);
      if (parent) {
        run("UPDATE offers SET status='superseded', superseded_by=? WHERE id=?", o.doc_id, parent.id);
        event(parent.id, 'superseded', `Replaced by ${o.doc_id}`);
      }
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    res.json({ ok: true, doc_id: o.doc_id, content_hash: hash });
  });

  app.get('/api/employer/offers', need('employer'), (req, res) => {
    const c = companyOf(req.user.id);
    res.json({ offers: all('SELECT * FROM offers WHERE company_id=? ORDER BY id DESC', c?.id) });
  });

  app.post('/api/offers/:docId/revoke', need('employer'), (req, res) => {
    const c = companyOf(req.user.id);
    const o = get("SELECT * FROM offers WHERE doc_id=? AND company_id=?", req.params.docId.toUpperCase(), c?.id);
    if (!o) return bad(res, 'Offer not found', 404);
    if (o.status === 'revoked') return bad(res, 'Already revoked.');
    const reason = str(req.body?.reason, 300);
    if (!reason) return bad(res, 'A revocation reason is required (shown to verifiers).');
    run("UPDATE offers SET status='revoked', revoke_reason=? WHERE id=?", reason, o.id);
    run('UPDATE salary_shares SET revoked=1 WHERE offer_id=?', o.id);
    event(o.id, 'revoked', reason);
    res.json({ ok: true });
  });

  // Employer attaches the final signed PDF; its SHA-256 lets anyone verify the exact file
  app.post('/api/offers/:docId/file', need('employer'), (req, res) => {
    const c = companyOf(req.user.id);
    const o = get('SELECT * FROM offers WHERE doc_id=? AND company_id=?', req.params.docId.toUpperCase(), c?.id);
    if (!o) return bad(res, 'Offer not found', 404);
    const f = decodeFile(req.body?.file);
    if (!f) return bad(res, 'Attach a file.');
    const clash = get('SELECT doc_id FROM offers WHERE file_hash=? AND id!=?', f.sha, o.id);
    if (clash) return bad(res, `This exact file is already sealed to ${clash.doc_id}. Each letter must be a unique file.`);
    let fp = o.fingerprint;
    if (str(req.body?.text, 50000)) fp = JSON.stringify(U.fingerprint(req.body.text, [o.candidate_name]));
    run('UPDATE offers SET file_hash=?, fingerprint=? WHERE id=?', f.sha, fp, o.id);
    event(o.id, 'file_sealed', `SHA-256 ${f.sha.slice(0, 16)}…`);
    res.json({ ok: true, file_hash: f.sha });
  });

  // Full letter (employer that issued it, or the candidate it was issued to)
  app.get('/api/offers/:docId/letter', need(), (req, res) => {
    const o = offerWithCo(req.params.docId);
    if (!o) return bad(res, 'Offer not found', 404);
    const c = req.user.role === 'employer' ? companyOf(req.user.id) : null;
    const isOwner = (c && c.id === o.company_id) || (req.user.email_verified && U.normEmail(req.user.email) === o.candidate_email) || req.user.role === 'admin';
    if (!isOwner) return bad(res, 'Only the issuer or the candidate can open the full letter.', 403);
    res.json({
      offer: o, text: letterText(o, o.company_name),
      events: all('SELECT type, detail, created_at FROM offer_events WHERE offer_id=? ORDER BY id', o.id),
      verify_url: `/verify?id=${o.doc_id}`,
    });
  });

  // Public verification by ID. Names are masked unless the verifier types the matching name.
  app.get('/api/verify/:docId', limit('verify', 120, 3600e3), (req, res) => {
    const o = offerWithCo(req.params.docId);
    if (!o) return res.json({ found: false });
    run('UPDATE offers SET verify_count=verify_count+1 WHERE id=?', o.id);
    event(o.id, 'verified', 'Public verification lookup');
    const nameGiven = str(req.query.name, 120);
    const nameMatch = nameGiven ? U.normCompany(nameGiven) === U.normCompany(o.candidate_name) : null;
    res.json({
      found: true,
      doc_id: o.doc_id, status: o.status, revoke_reason: o.revoke_reason, superseded_by: o.superseded_by, version: o.version,
      issue_date: o.issue_date, designation: o.designation, location: o.location, joining_date: o.joining_date,
      candidate: nameMatch ? o.candidate_name : U.maskName(o.candidate_name), name_match: nameMatch,
      candidate_response: o.candidate_response, responded_at: o.responded_at,
      employer: { name: o.company_name, verified: o.company_status === 'verified', reg_type: o.reg_type, reg_id_hint: o.reg_id ? `${o.reg_id.slice(0, 4)}••••${o.reg_id.slice(-3)}` : null, domain: o.email_domain },
      content_hash: o.content_hash, file_sealed: !!o.file_hash, verify_count: o.verify_count + 1,
      salary: 'Private — visible only through a candidate-issued share link',
    });
  });

  // Public verification by uploading the file -> SHA-256 lookup
  // Upload a file and/or its text. Checks, in order:
  //  1. exact SHA-256 match with a sealed final PDF
  //  2. Registry ID printed on the document (or typed) -> field-by-field comparison with the record
  //  3. no ID -> text fingerprint similarity to find which registered letter it imitates
  app.post('/api/verify/file', limit('verifyfile', 60, 3600e3), (req, res) => {
    const f = decodeFile(req.body?.file);
    const text = str(req.body?.text, 60000);
    if (!f && text.length < 40) return bad(res, 'Attach the letter file or paste its full text.');
    const out = { sha256: f?.sha || null, exact_match: null, doc_id: null, method: null, comparison: null, sealed_mismatch: false, similarity: null };

    const exact = f ? get('SELECT doc_id FROM offers WHERE file_hash=?', f.sha) : null;
    if (exact) { out.exact_match = exact.doc_id; out.doc_id = exact.doc_id; out.method = 'sealed_file'; }

    if (!out.doc_id) {
      const ids = [...new Set((text.toUpperCase().match(/\bHV-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b/g) || []).concat(str(req.body?.docId, 20).toUpperCase() || []))].filter(Boolean);
      const hit = ids.map((id) => get('SELECT doc_id FROM offers WHERE doc_id=?', id)).find(Boolean);
      if (hit) { out.doc_id = hit.doc_id; out.method = 'registry_id'; }
      else if (ids.length) { out.claimed_ids = ids; out.method = 'unknown_id'; }
    }
    if (!out.doc_id && text) {
      const fp = U.fingerprint(text);
      let best = null;
      for (const o of all('SELECT doc_id, fingerprint FROM offers WHERE fingerprint IS NOT NULL')) {
        const sim = U.similarity(fp, U.parseFp(o.fingerprint));
        if (sim >= 0.5 && (!best || sim > best.sim)) best = { doc_id: o.doc_id, sim };
      }
      if (best) { out.doc_id = best.doc_id; out.method = 'text_similarity'; out.similarity = Math.round(best.sim * 100); }
    }

    if (out.doc_id) {
      const o = offerWithCo(out.doc_id);
      out.status = o.status;
      out.employer = o.company_name;
      if (text && out.method !== 'sealed_file') out.comparison = compareWithRegistry(text, o);
      if (f && o.file_hash && o.file_hash !== f.sha) out.sealed_mismatch = true;
      run('UPDATE offers SET verify_count=verify_count+1 WHERE id=?', o.id);
      event(o.id, 'verified', `Document check (${out.method})${out.comparison?.tampered ? ' — fields differ' : ''}`);
    }
    // overall verdict
    if (out.exact_match) out.verdict = out.status === 'active' ? 'authentic' : out.status;
    else if (out.method === 'unknown_id') out.verdict = 'forged_id';
    else if (!out.doc_id) out.verdict = 'not_registered';
    else if (out.comparison?.tampered) out.verdict = 'tampered';
    else if (out.method === 'text_similarity') out.verdict = 'copy_without_id';
    else if (out.status !== 'active') out.verdict = out.status;
    else out.verdict = out.sealed_mismatch ? 'content_matches_file_differs' : (out.comparison ? 'content_matches' : 'id_found');
    res.json(out);
  });

  // ---------- candidate side ----------
  app.get('/api/me/offers', needVerified('candidate'), (req, res) => {
    const offers = all(`SELECT o.*, c.name AS company_name, c.status AS company_status FROM offers o JOIN companies c ON c.id=o.company_id
      WHERE o.candidate_email=? ORDER BY o.id DESC`, U.normEmail(req.user.email));
    for (const o of offers) {
      o.shares = all('SELECT id, token, mode, recipient, purpose, expires_at, max_views, revoked, access_count, created_at FROM salary_shares WHERE offer_id=? ORDER BY id DESC', o.id);
      for (const s of o.shares) s.log = all('SELECT accessed_at, ip FROM share_access WHERE share_id=? ORDER BY id DESC LIMIT 10', s.id);
    }
    res.json({ offers });
  });
  const myOffer = (req, docId) => get('SELECT * FROM offers WHERE doc_id=? AND candidate_email=?', String(docId).toUpperCase(), U.normEmail(req.user.email));

  app.post('/api/offers/:docId/respond', needVerified('candidate'), (req, res) => {
    const o = myOffer(req, req.params.docId);
    if (!o) return bad(res, 'Offer not found', 404);
    if (o.status !== 'active') return bad(res, `This letter is ${o.status}; you cannot respond to it.`);
    const r = req.body?.response === 'declined' ? 'declined' : 'accepted';
    run("UPDATE offers SET candidate_response=?, responded_at=datetime('now') WHERE id=?", r, o.id);
    event(o.id, r, 'Candidate response recorded');
    res.json({ ok: true });
  });

  app.post('/api/offers/:docId/benchmark', needVerified('candidate'), (req, res) => {
    const o = myOffer(req, req.params.docId);
    if (!o) return bad(res, 'Offer not found', 404);
    run('UPDATE offers SET benchmark_optin=? WHERE id=?', req.body?.optin ? 1 : 0, o.id);
    res.json({ ok: true });
  });

  // =================== Candidate-controlled salary sharing ===================
  app.post('/api/offers/:docId/shares', needVerified('candidate'), (req, res) => {
    const o = myOffer(req, req.params.docId);
    if (!o) return bad(res, 'Offer not found', 404);
    if (o.status !== 'active') return bad(res, 'You can only share an active letter.');
    const b = req.body || {};
    const mode = ['exact', 'band', 'confirm'].includes(b.mode) ? b.mode : 'band';
    const recipient = str(b.recipient, 120);
    if (!recipient) return bad(res, 'Say who this link is for (e.g. "HDFC Bank – home loan").');
    const days = Math.min(90, Math.max(1, Number(b.expiresInDays) || 7));
    const t = U.token(18);
    run(`INSERT INTO salary_shares (offer_id,token,mode,recipient,purpose,expires_at,max_views) VALUES (?,?,?,?,?,datetime('now', ?),?)`,
      o.id, t, mode, recipient, str(b.purpose, 200), `+${days} days`, Math.max(0, Number(b.maxViews) || 0));
    event(o.id, 'share_created', `${mode} share for ${recipient}`);
    res.json({ ok: true, token: t, url: `/share?t=${t}` });
  });
  app.delete('/api/shares/:id', needVerified('candidate'), (req, res) => {
    const s = get(`SELECT s.* FROM salary_shares s JOIN offers o ON o.id=s.offer_id WHERE s.id=? AND o.candidate_email=?`, Number(req.params.id), U.normEmail(req.user.email));
    if (!s) return bad(res, 'Share not found', 404);
    run('UPDATE salary_shares SET revoked=1 WHERE id=?', s.id);
    event(s.offer_id, 'share_revoked', s.recipient);
    res.json({ ok: true });
  });
  app.get('/api/share/:token', limit('share', 120, 3600e3), (req, res) => {
    const s = get("SELECT s.*, (s.expires_at < datetime('now')) AS expired FROM salary_shares s WHERE token=?", req.params.token);
    if (!s) return res.json({ valid: false, reason: 'Link not found.' });
    if (s.revoked) return res.json({ valid: false, reason: 'The candidate revoked this link.' });
    if (s.expired) return res.json({ valid: false, reason: 'This link has expired.' });
    if (s.max_views && s.access_count >= s.max_views) return res.json({ valid: false, reason: 'View limit reached.' });
    const o = get('SELECT o.*, c.name AS company_name, c.status AS company_status FROM offers o JOIN companies c ON c.id=o.company_id WHERE o.id=?', s.offer_id);
    run('UPDATE salary_shares SET access_count=access_count+1 WHERE id=?', s.id);
    run('INSERT INTO share_access (share_id, ip, user_agent) VALUES (?,?,?)', s.id, req.ip, str(req.headers['user-agent'], 200));
    let salary;
    if (s.mode === 'exact') salary = o.ctc ? `${o.currency} ${Number(o.ctc).toLocaleString('en-IN')} per annum` : 'Not recorded';
    else if (s.mode === 'band') salary = U.salaryBand(o.ctc);
    else salary = 'Not shared (employment confirmation only)';
    res.json({
      valid: true, recipient: s.recipient, purpose: s.purpose, mode: s.mode, expires_at: s.expires_at,
      offer: { doc_id: o.doc_id, status: o.status, candidate: o.candidate_name, designation: o.designation, employer: o.company_name,
        employer_verified: o.company_status === 'verified', joining_date: o.joining_date, issue_date: o.issue_date, candidate_response: o.candidate_response },
      salary,
    });
  });

  // Anonymous benchmarks: only offers whose candidate opted in, only groups of 3+
  app.get('/api/salary/benchmarks', (req, res) => {
    const q = `%${str(req.query.q, 80)}%`;
    const rows = all(`SELECT designation, ctc FROM offers WHERE benchmark_optin=1 AND ctc>0 AND status!='revoked' AND designation LIKE ?`, q);
    const groups = {};
    for (const r of rows) (groups[r.designation.trim().toLowerCase()] ||= []).push(r.ctc);
    const out = Object.entries(groups).filter(([, v]) => v.length >= 3).map(([role, v]) => {
      v.sort((a, b) => a - b);
      const pct = (p) => v[Math.min(v.length - 1, Math.floor(p * v.length))];
      return { role, samples: v.length, p25: pct(0.25), median: pct(0.5), p75: pct(0.75) };
    });
    res.json({ benchmarks: out, min_group: 3 });
  });

  // =================== Verity Check (scam checker) ===================
  app.post('/api/checks', limit('check', 30, 3600e3), async (req, res, next) => {
    try {
      const b = req.body || {};
      const f = decodeFile(b.file);
      const input = {
        company: str(b.company, 160), jobTitle: str(b.jobTitle, 140), website: str(b.website, 200), country: str(b.country, 60) || 'India',
        compensation: str(b.compensation, 80), recruiterName: str(b.recruiterName, 120), recruiterEmail: str(b.recruiterEmail, 160),
        recruiterPhone: str(b.recruiterPhone, 30), interview: str(b.interview, 5), feeAsked: str(b.feeAsked, 5), feeDetails: str(b.feeDetails, 200),
        urgency: str(b.urgency, 10), visa: str(b.visa, 10), agencyLicence: str(b.agencyLicence, 60), channel: str(b.channel, 20),
        offerText: str(b.offerText, 50000), docId: str(b.docId, 20), candidateName: str(b.candidateName, 120), candidateEmail: U.normEmail(b.candidateEmail),
        fileHash: f?.sha || null, fileMeta: b.fileMeta && typeof b.fileMeta === 'object' ? b.fileMeta : null,
      };
      const result = await analyze(input);
      const public_id = `VC-${U.randomCode(2, 4)}`;
      const stored = { ...input, offerText: input.offerText ? `${input.offerText.slice(0, 400)}${input.offerText.length > 400 ? '…' : ''}` : '' };
      run(`INSERT INTO checks (public_id,user_id,company_name,candidate_name,candidate_email,input,file_hash,file_name,fingerprint,verdict,score,signals)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, public_id, req.user?.id || null, input.company, input.candidateName, input.candidateEmail,
      JSON.stringify(stored), input.fileHash, f?.name || null, result.fingerprint ? JSON.stringify(result.fingerprint) : null,
      result.verdict, result.score, JSON.stringify(result.signals));
      if (result.verdict === 'high') RINGS.scheduleRebuild();
      res.json({ id: public_id, verdict: result.verdict, score: result.score, signals: result.signals, file_hash: input.fileHash, live: result.live,
        duplicates: { exact_file: result.duplicates.exactFile.length, similar: result.duplicates.similarChecks.length, scam_templates: result.duplicates.scamTemplates.length } });
    } catch (e) { next(e); }
  });
  app.get('/api/checks/:id', (req, res) => {
    const c = get('SELECT * FROM checks WHERE public_id=?', req.params.id);
    if (!c) return bad(res, 'Report not found', 404);
    const input = JSON.parse(c.input || '{}');
    delete input.candidateEmail; delete input.recruiterPhone;
    res.json({ id: c.public_id, created_at: c.created_at, verdict: c.verdict, score: c.score, signals: JSON.parse(c.signals || '[]'), input, file_hash: c.file_hash });
  });

  // =================== Evidence-backed Fraud Blacklist ===================
  const corroboration = (r) => {
    const hits = blacklistMatches({ company: r.entity_company, domain: r.entity_domain, email: r.entity_email, phone: r.entity_phone, upi: r.entity_upi }, ['verified', 'disputed']);
    return hits.filter((h) => h.report.id !== r.id).length;
  };
  const publicReport = (r, full = false) => ({
    id: r.public_id, status: r.status, scam_type: r.scam_type, company: r.entity_company, domain: r.entity_domain, email: r.entity_email,
    phone: r.entity_phone, upi: r.entity_upi, person: r.entity_person, amount_lost: r.amount_lost, verified_at: r.verified_at, created_at: r.created_at,
    evidence: all('SELECT kind, mime, size, sha256, created_at FROM evidence WHERE report_id=?', r.id),
    corroborating_reports: corroboration(r),
    description: full ? r.description : String(r.description).slice(0, 220),
    dispute_open: !!get("SELECT 1 x FROM disputes WHERE report_id=? AND status='open'", r.id),
    reporter_verified: !!r.reporter_verified,
  });

  // Email ownership for reporters / disputing parties (no account needed)
  app.post('/api/blacklist/otp', limit('blotp', 10, 3600e3), wrap(async (req, res) => {
    const email = U.normEmail(req.body?.email);
    if (!emailOk(email)) return bad(res, 'Enter a valid email.');
    res.json({ ok: true, ...(await OTP.issue(email, 'report')) });
  }));
  // logged-in users whose account email is verified skip the code
  const emailProven = (req, email, code) => (req.user?.email_verified && U.normEmail(req.user.email) === email) || OTP.consume(email, 'report', code);

  app.get('/api/blacklist', (req, res) => {
    const q = str(req.query.q, 120);
    let rows = all("SELECT * FROM blacklist_reports WHERE status IN ('verified','disputed') ORDER BY verified_at DESC LIMIT 300");
    if (q) {
      const hits = new Set(blacklistMatches({ company: q, domain: q.includes('.') ? q : '', email: q.includes('@') ? q : '', phone: q, upi: q }, ['verified', 'disputed']).map((h) => h.report.id));
      const lq = q.toLowerCase();
      rows = rows.filter((r) => hits.has(r.id) || [r.entity_company, r.entity_domain, r.entity_email, r.entity_person, r.entity_upi, r.scam_type]
        .some((v) => v && String(v).toLowerCase().includes(lq)));
    }
    res.json({ results: rows.map((r) => publicReport(r)) });
  });
  app.get('/api/blacklist/:id', (req, res) => {
    const r = get("SELECT * FROM blacklist_reports WHERE public_id=? AND status IN ('verified','disputed')", req.params.id);
    if (!r) return bad(res, 'Not found (it may be pending review or removed).', 404);
    res.json(publicReport(r, true));
  });

  app.post('/api/blacklist/reports', limit('report', 10, 3600e3), (req, res) => {
    const b = req.body || {};
    const name = str(b.reporterName, 120) || req.user?.name; const email = U.normEmail(b.reporterEmail || req.user?.email);
    if (!name || !emailOk(email)) return bad(res, 'Your name and email are required (kept private; used only if moderators need to contact you).');
    if (str(b.description).length < 40) return bad(res, 'Describe what happened in at least 40 characters.');
    const ids = [b.company, b.domain, b.email, b.phone, b.upi].map((x) => str(x)).filter(Boolean);
    if (!ids.length) return bad(res, 'Give at least one identifier of the scammer (company, domain, email, phone or UPI).');
    const files = (Array.isArray(b.evidence) ? b.evidence : []).slice(0, 6).map((e) => ({ ...decodeFile(e), kind: str(e.kind, 30) || 'other' })).filter((e) => e.buf);
    if (!files.length) return bad(res, 'Attach at least one piece of evidence (screenshot, letter, payment receipt or chat). The blacklist only lists evidence-backed reports.');
    if (!b.declaration) return bad(res, 'Please confirm the declaration that your report is truthful.');
    if (!emailProven(req, email, b.code)) return bad(res, 'Verify your email: request a code and enter it (prevents fake or spam reports).');
    const public_id = `BL-${U.randomCode(2, 4)}`;
    const text = str(b.offerText, 50000);
    db.exec('BEGIN');
    try {
      const r = run(`INSERT INTO blacklist_reports (public_id,reporter_user_id,reporter_name,reporter_email,entity_company,entity_domain,entity_email,entity_phone,
        entity_upi,entity_person,scam_type,amount_lost,description,offer_text,fingerprint,reporter_verified) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)`,
      public_id, req.user?.id || null, name, email, str(b.company, 160), U.domainOf(b.domain) || null, U.normEmail(b.email) || null, str(b.phone, 30) || null,
      U.normUpi(b.upi) || null, str(b.person, 120) || null, str(b.scamType, 80), Math.max(0, Number(b.amountLost) || 0), str(b.description, 6000),
      text || null, text ? JSON.stringify(U.fingerprint(text)) : null);
      const rid = Number(r.lastInsertRowid);
      for (const f of files) {
        const stored = path.join('uploads', `${public_id}-${f.sha.slice(0, 12)}`);
        fs.writeFileSync(path.join(DATA_DIR, stored), f.buf);
        run('INSERT INTO evidence (report_id,kind,filename,mime,size,sha256,stored_path) VALUES (?,?,?,?,?,?,?)', rid, f.kind, f.name, f.mime, f.size, f.sha, stored);
      }
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    modlog('blacklist_report', public_id, 'submitted', null, 'pending', `${files.length} evidence file(s), reporter email verified`);
    res.json({ ok: true, id: public_id });
  });

  app.post('/api/blacklist/:id/dispute', limit('dispute', 5, 3600e3), (req, res) => {
    const r = get("SELECT * FROM blacklist_reports WHERE public_id=? AND status IN ('verified','disputed')", req.params.id);
    if (!r) return bad(res, 'Report not found', 404);
    const b = req.body || {};
    if (!str(b.name) || !emailOk(U.normEmail(b.email)) || str(b.statement).length < 40) return bad(res, 'Name, email and a statement of at least 40 characters are required.');
    if (!emailProven(req, U.normEmail(b.email), b.code)) return bad(res, 'Verify your email: request a code and enter it.');
    run('INSERT INTO disputes (report_id,name,email,statement) VALUES (?,?,?,?)', r.id, str(b.name, 120), U.normEmail(b.email), str(b.statement, 6000));
    run("UPDATE blacklist_reports SET status='disputed' WHERE id=?", r.id);
    modlog('dispute', r.public_id, 'dispute_opened', r.status, 'disputed', 'Named party filed a dispute; listing labelled “under dispute” pending review');
    res.json({ ok: true });
  });

  // =================== Admin ===================
  const admin = need('admin');
  app.get('/api/admin/overview', admin, (req, res) => {
    const count = (sql) => get(sql).n;
    res.json({
      pending_companies: count("SELECT COUNT(*) n FROM companies WHERE status='pending'"),
      pending_reports: count("SELECT COUNT(*) n FROM blacklist_reports WHERE status='pending'"),
      open_disputes: count("SELECT COUNT(*) n FROM disputes WHERE status='open'"),
      open_grievances: count("SELECT COUNT(*) n FROM grievances WHERE status='open'"),
      verdicts: all('SELECT verdict, COUNT(*) n FROM checks GROUP BY verdict'),
      recent_checks: all('SELECT public_id, company_name, verdict, score, created_at FROM checks ORDER BY id DESC LIMIT 15'),
    });
  });
  app.get('/api/admin/companies', admin, (req, res) => {
    const rows = all(`SELECT c.*, u.name AS owner_name, u.email AS owner_email, u.email_verified AS owner_email_verified FROM companies c
      LEFT JOIN users u ON u.id=c.owner_user_id ORDER BY (c.status='pending') DESC, c.id DESC`);
    res.json({ companies: rows.map((c) => ({ ...c, free_mail_domain: FREE_MAIL.has(c.email_domain), website_domain_match: !!c.website && U.rootDomain(c.website) === U.rootDomain(c.email_domain) })) });
  });
  app.post('/api/admin/companies/:id', admin, (req, res) => {
    const status = ['verified', 'rejected', 'pending'].includes(req.body?.status) ? req.body.status : null;
    if (!status) return bad(res, 'Bad status');
    const c = get('SELECT c.*, u.email_verified FROM companies c LEFT JOIN users u ON u.id=c.owner_user_id WHERE c.id=?', Number(req.params.id));
    if (!c) return bad(res, 'Not found', 404);
    if (status === 'verified' && !c.email_verified) return bad(res, 'The employer has not proven ownership of their work email yet (OTP). Cannot verify.');
    if (status === 'verified' && FREE_MAIL.has(c.email_domain)) return bad(res, `@${c.email_domain} is a free-mail domain and cannot prove company ownership. Ask the employer to register with their company email.`);
    run(`UPDATE companies SET status=?, admin_note=?, verified_at=CASE WHEN ?='verified' THEN datetime('now') ELSE verified_at END WHERE id=?`,
      status, str(req.body?.note, 500), status, c.id);
    modlog('employer', c.name, status, c.status, status, status === 'verified' ? `Registration (${c.reg_type || 'ID'}) reviewed; @${c.email_domain} ownership proven by OTP` : str(req.body?.note, 300));
    res.json({ ok: true });
  });
  app.get('/api/admin/reports', admin, (req, res) => {
    const st = str(req.query.status) || 'pending';
    const rows = all('SELECT * FROM blacklist_reports WHERE status=? ORDER BY id DESC', st);
    res.json({ reports: rows.map((r) => ({ ...r, fingerprint: undefined, evidence: all('SELECT id, kind, filename, mime, size, sha256 FROM evidence WHERE report_id=?', r.id),
      corroborating_reports: corroboration(r), disputes: all('SELECT * FROM disputes WHERE report_id=? ORDER BY id DESC', r.id) })) });
  });
  app.post('/api/admin/reports/:id', admin, (req, res) => {
    const r = get('SELECT * FROM blacklist_reports WHERE id=?', Number(req.params.id));
    if (!r) return bad(res, 'Not found', 404);
    const status = ['verified', 'rejected', 'removed', 'pending'].includes(req.body?.status) ? req.body.status : null;
    if (!status) return bad(res, 'Bad status');
    if (status === 'verified' && !get('SELECT COUNT(*) n FROM evidence WHERE report_id=?', r.id).n) return bad(res, 'Cannot verify a report without evidence.');
    run(`UPDATE blacklist_reports SET status=?, admin_note=?, verified_at=CASE WHEN ?='verified' THEN datetime('now') ELSE verified_at END WHERE id=?`,
      status, str(req.body?.note, 1000), status, r.id);
    const evCount = get('SELECT COUNT(*) n FROM evidence WHERE report_id=?', r.id).n;
    RINGS.scheduleRebuild();
    modlog('blacklist_report', r.public_id, status, r.status, status,
      status === 'verified' ? `Evidence reviewed (${evCount} file(s)); published` : (str(req.body?.note, 300) || `Report ${status}`));
    res.json({ ok: true });
  });

  // =================== Public transparency ===================
  app.get('/api/transparency', (req, res) => {
    const c = (sql, ...p) => get(sql, ...p).n;
    res.json({
      reports: {
        received: c('SELECT COUNT(*) n FROM blacklist_reports'),
        pending: c("SELECT COUNT(*) n FROM blacklist_reports WHERE status='pending'"),
        verified: c("SELECT COUNT(*) n FROM blacklist_reports WHERE status IN ('verified','disputed')"),
        rejected: c("SELECT COUNT(*) n FROM blacklist_reports WHERE status='rejected'"),
        removed: c("SELECT COUNT(*) n FROM blacklist_reports WHERE status='removed'"),
        avg_hours_to_verify: get("SELECT ROUND(AVG((julianday(verified_at)-julianday(created_at))*24),1) n FROM blacklist_reports WHERE verified_at IS NOT NULL AND verified_at>=created_at").n,
        evidence_files: c('SELECT COUNT(*) n FROM evidence'),
      },
      disputes: {
        filed: c('SELECT COUNT(*) n FROM disputes'), open: c("SELECT COUNT(*) n FROM disputes WHERE status='open'"),
        upheld: c("SELECT COUNT(*) n FROM disputes WHERE status='upheld'"), rejected: c("SELECT COUNT(*) n FROM disputes WHERE status='rejected'"),
      },
      employers: { verified: c("SELECT COUNT(*) n FROM companies WHERE status='verified'"), rejected: c("SELECT COUNT(*) n FROM companies WHERE status='rejected'"), pending: c("SELECT COUNT(*) n FROM companies WHERE status='pending'") },
      registry: { issued: c('SELECT COUNT(*) n FROM offers'), revoked: c("SELECT COUNT(*) n FROM offers WHERE status='revoked'"), verifications: c('SELECT COALESCE(SUM(verify_count),0) n FROM offers') },
      checks: { total: c('SELECT COUNT(*) n FROM checks'), high: c("SELECT COUNT(*) n FROM checks WHERE verdict='high'") },
      log: all('SELECT subject_type, subject_ref, action, from_status, to_status, public_note, created_at FROM moderation_log ORDER BY id DESC LIMIT 100'),
    });
  });
  app.post('/api/admin/disputes/:id', admin, (req, res) => {
    const d = get('SELECT * FROM disputes WHERE id=?', Number(req.params.id));
    if (!d) return bad(res, 'Not found', 404);
    const upheld = req.body?.status === 'upheld';
    run('UPDATE disputes SET status=?, admin_note=? WHERE id=?', upheld ? 'upheld' : 'rejected', str(req.body?.note, 1000), d.id);
    run('UPDATE blacklist_reports SET status=? WHERE id=?', upheld ? 'removed' : 'verified', d.report_id);
    const rep = get('SELECT public_id FROM blacklist_reports WHERE id=?', d.report_id);
    RINGS.scheduleRebuild();
    modlog('dispute', rep.public_id, upheld ? 'dispute_upheld' : 'dispute_rejected', 'disputed', upheld ? 'removed' : 'verified',
      upheld ? 'Dispute upheld; listing removed' : 'Dispute rejected after review; listing kept');
    res.json({ ok: true });
  });
  app.get('/api/admin/evidence/:id', admin, (req, res) => {
    const e = get('SELECT * FROM evidence WHERE id=?', Number(req.params.id));
    if (!e) return res.status(404).end();
    res.set('Content-Type', e.mime);
    res.set('Content-Disposition', `inline; filename="${e.filename}"`);
    res.set('Content-Security-Policy', "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'");
    res.sendFile(path.join(DATA_DIR, e.stored_path));
  });
  app.get('/api/admin/grievances', admin, (req, res) => res.json({ grievances: all('SELECT * FROM grievances ORDER BY id DESC LIMIT 200') }));
  app.post('/api/admin/grievances/:id', admin, (req, res) => {
    run('UPDATE grievances SET status=? WHERE id=?', ['open', 'in_progress', 'resolved'].includes(req.body?.status) ? req.body.status : 'open', Number(req.params.id));
    res.json({ ok: true });
  });
};

module.exports.letterText = letterText;
module.exports.contentHash = contentHash;
