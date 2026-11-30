// Logged-in end-to-end flows against a LOCAL HireVerity server with seeded demo data.
// Usage: start a local server with demo data (npm run seed && PORT=3999 npm start), then: npm run test:e2e
const B = process.argv[2] || 'http://localhost:3999';
const results = [];
const ok = (name, cond, info = '') => results.push({ name, pass: !!cond, info });

function client() {
  let cookie = '';
  const call = async (method, p, body, extraHeaders = {}) => {
    const r = await fetch(B + p, { method, headers: { 'content-type': 'application/json', 'X-HV': '1', ...(cookie ? { cookie } : {}), ...extraHeaders }, body: body ? JSON.stringify(body) : undefined, redirect: 'manual' });
    const sc = r.headers.get('set-cookie');
    if (sc && /hv_sid=/.test(sc)) cookie = sc.match(/hv_sid=[^;]*/)[0];
    let j = null; try { j = await r.json(); } catch {}
    return { s: r.status, j };
  };
  return { get: (p) => call('GET', p), post: (p, b) => call('POST', p, b || {}), put: (p, b) => call('PUT', p, b), del: (p) => call('DELETE', p) };
}

(async () => {
  const cfg = await client().get('/api/config');
  ok('local config (demo OTP on locally)', cfg.j?.demo_otp === true, JSON.stringify(cfg.j));

  // ---- new candidate: register -> gated -> OTP verify ----
  const c = client();
  const reg = await c.post('/api/auth/register', { role: 'candidate', name: 'Test Candidate', email: 'e2e.cand@demo.test', password: 'LocalTest-2026', consent: true });
  ok('register candidate', reg.s === 200 && reg.j.ok, JSON.stringify(reg.j).slice(0, 120));
  const gated = await c.get('/api/me/offers');
  ok('offers gated until email verified', gated.s === 403 && gated.j.code === 'EMAIL_UNVERIFIED');
  const code = reg.j?.otp?.demo_code || (await c.post('/api/auth/email/send')).j?.demo_code;
  ok('signup OTP issued (demo)', !!code);
  const wrong = await c.post('/api/auth/email/verify', { code: '000000' }); ok('wrong OTP rejected', wrong.s === 400);
  const good = await c.post('/api/auth/email/verify', { code }); ok('correct OTP verifies email', good.s === 200);
  const me = await c.get('/api/auth/me'); ok('me shows verified', me.j?.user?.email_verified === true);
  const prof = await c.put('/api/me/profile', { name: 'Test Candidate', skills: 'node.js, postgresql, aws', experience_years: 3, notice_period: '30', salary_expectation: 1500000, salary_visibility: 'band', resume_text: 'Built APIs' });
  ok('update profile', prof.s === 200);
  const apply = await c.post('/api/jobs/1/apply', { consent: true, answers: ['yes', 'yes'] }); ok('apply to job with consent', apply.s === 200, apply.j?.error);
  const dup = await c.post('/api/jobs/1/apply', { consent: true, answers: ['yes', 'yes'] }); ok('duplicate application blocked', dup.s === 400);
  const save = await c.post('/api/jobs/2/save'); ok('save job', save.j?.saved === true);
  const apps = await c.get('/api/me/applications'); ok('my applications', apps.j?.applications?.length === 1 && apps.j.saved.length === 1);

  // ---- employer: pipeline + issue offer ----
  const e = client();
  const el = await e.post('/api/auth/login', { email: 'hr@nimbuslabs.example', password: 'Employer@123' }); ok('employer login (seed account)', el.s === 200);
  const ej = await e.get('/api/employer/jobs'); ok('employer jobs', ej.j?.jobs?.length >= 3);
  const appl = await e.get('/api/employer/jobs/1/applicants');
  const mine = appl.j?.applicants?.find((a) => a.name === 'Test Candidate');
  ok('applicant visible with fit score', !!mine && mine.fit === 75, mine?.fit);
  ok('contact masked before interview', mine && mine.email.includes('***'), mine?.email);
  ok('salary shown as band (candidate choice)', mine && /LPA/.test(mine.salary_expectation), mine?.salary_expectation);
  await e.put(`/api/applications/${mine.id}`, { status: 'interview', notes: 'good' });
  const appl2 = await e.get('/api/employer/jobs/1/applicants');
  ok('contact revealed at interview stage', appl2.j.applicants.find((a) => a.id === mine.id)?.email === 'e2e.cand@demo.test');
  const nj = await e.post('/api/jobs', { title: 'E2E Test Role', location: 'Pune', salary_min: 500000, salary_max: 800000, knockout: [{ q: 'Can you join in 30 days?', expected: 'yes' }] });
  ok('post a job', nj.s === 200 && nj.j.id);
  const off = await e.post('/api/offers', { candidateName: 'Test Candidate', candidateEmail: 'e2e.cand@demo.test', designation: 'Backend Engineer', ctc: 1600000, location: 'Bengaluru', joiningDate: '2027-02-01' });
  ok('issue registry offer', off.s === 200 && /^HV-/.test(off.j.doc_id), off.j?.error || off.j?.doc_id);
  const doc = off.j?.doc_id;
  const dupOff = await e.post('/api/offers', { candidateName: 'Test Candidate', candidateEmail: 'e2e.cand@demo.test', designation: 'Backend Engineer' });
  ok('duplicate active offer guarded (409)', dupOff.s === 409);
  const rev = await e.post('/api/offers', { candidateName: 'Test Candidate', candidateEmail: 'e2e.cand@demo.test', designation: 'Senior Backend Engineer', ctc: 1800000, replaceDocId: doc });
  ok('revise offer (supersede)', rev.s === 200, rev.j?.error);
  const v1 = await client().get(`/api/verify/${doc}`); ok('old version shows superseded', v1.j?.status === 'superseded' && v1.j.superseded_by === rev.j?.doc_id);
  const doc2 = rev.j?.doc_id;

  // ---- candidate: accept + salary share ----
  const offers = await c.get('/api/me/offers'); ok('candidate sees offers', offers.j?.offers?.length === 2);
  const acc = await c.post(`/api/offers/${doc2}/respond`, { response: 'accepted' }); ok('accept offer', acc.s === 200);
  const letter = await c.get(`/api/offers/${doc2}/letter`); ok('candidate opens full letter', letter.s === 200 && letter.j.offer.ctc === 1800000);
  const other = await c.get('/api/offers/HV-DEMO-NMBS-0002/letter'); ok("cannot open someone else's letter", other.s === 403);
  const sh = await c.post(`/api/offers/${doc2}/shares`, { recipient: 'Landlord', mode: 'exact', maxViews: 1, expiresInDays: 3 });
  ok('create salary share link', sh.s === 200 && sh.j.token);
  const view1 = await client().get(`/api/share/${sh.j.token}`); ok('share shows exact CTC', view1.j?.valid && /18,00,000/.test(view1.j.salary), view1.j?.salary);
  const view2 = await client().get(`/api/share/${sh.j.token}`); ok('view limit enforced', view2.j?.valid === false);
  const sh2 = await c.post(`/api/offers/${doc2}/shares`, { recipient: 'Bank', mode: 'band' });
  const shares = (await c.get('/api/me/offers')).j.offers.find((o) => o.doc_id === doc2).shares;
  const del = await c.del(`/api/shares/${shares.find((s) => s.recipient === 'Bank').id}`); ok('revoke share link', del.s === 200);
  const view3 = await client().get(`/api/share/${sh2.j.token}`); ok('revoked link stops working', view3.j?.valid === false && /revoked/i.test(view3.j.reason));
  const bm = await c.post(`/api/offers/${doc2}/benchmark`, { optin: true }); ok('benchmark opt-in', bm.s === 200);

  // ---- employer revoke ----
  const rv = await e.post(`/api/offers/${doc2}/revoke`, { reason: 'E2E test revocation' }); ok('employer revokes offer', rv.s === 200);
  const v2 = await client().get(`/api/verify/${doc2}`); ok('public sees revoked + reason', v2.j?.status === 'revoked' && v2.j.revoke_reason === 'E2E test revocation');

  // ---- blacklist report with OTP -> admin verify -> dispute -> transparency ----
  const anon = client();
  const otp = await anon.post('/api/blacklist/otp', { email: 'e2e.reporter@demo.test' }); ok('reporter OTP issued (demo)', !!otp.j?.demo_code, otp.j?.error);
  const report = await anon.post('/api/blacklist/reports', { reporterName: 'Reporter', reporterEmail: 'e2e.reporter@demo.test', code: otp.j?.demo_code, company: 'E2E Fake Corp', phone: '+91 90040 11223', description: 'They asked me for a registration fee of 3000 rupees and disappeared.', declaration: true, evidence: [{ name: 'chat.txt', mime: 'text/plain', base64: Buffer.from('chat export').toString('base64'), kind: 'chat' }] });
  ok('submit evidence-backed report', report.s === 200 && /^BL-/.test(report.j.id), report.j?.error);
  const a = client();
  const al = await a.post('/api/auth/login', { email: 'admin@hireverity.test', password: 'Admin@12345' }); ok('admin login (local seed)', al.s === 200);
  const pend = await a.get('/api/admin/reports?status=pending'); const rep = pend.j?.reports?.find((r) => r.public_id === report.j?.id);
  ok('admin sees pending report + evidence', rep && rep.evidence.length === 1);
  ok('corroboration counted (shared phone)', rep && rep.corroborating_reports >= 1, rep?.corroborating_reports);
  const ver = await a.post(`/api/admin/reports/${rep.id}`, { status: 'verified' }); ok('admin verifies report', ver.s === 200);
  const pub = await client().get(`/api/blacklist/${report.j.id}`); ok('report now public', pub.s === 200);
  const dotp = await anon.post('/api/blacklist/otp', { email: 'e2e.accused@demo.test' });
  const disp = await anon.post(`/api/blacklist/${report.j.id}/dispute`, { name: 'Accused', email: 'e2e.accused@demo.test', code: dotp.j?.demo_code, statement: 'This is a mistake, we are a registered company and never charge fees.' });
  ok('dispute with OTP', disp.s === 200, disp.j?.error);
  const dl = (await a.get('/api/admin/reports?status=disputed')).j.reports.find((r) => r.public_id === report.j.id);
  const dec = await a.post(`/api/admin/disputes/${dl.disputes[0].id}`, { status: 'upheld', note: 'test' }); ok('admin upholds dispute', dec.s === 200);
  const gone = await client().get(`/api/blacklist/${report.j.id}`); ok('listing removed after upheld dispute', gone.s === 404);
  const tr = await client().get('/api/transparency');
  ok('transparency log records decisions', ['submitted', 'verified', 'dispute_opened', 'dispute_upheld'].every((x) => tr.j.log.some((l) => l.subject_ref === report.j.id && l.action === x)));

  // ---- employer verification gate ----
  const comps = await a.get('/api/admin/companies'); const orbit = comps.j.companies.find((x) => x.name === 'Orbit Fintech');
  const gate = await a.post(`/api/admin/companies/${orbit.id}`, { status: 'verified' }); ok('cannot verify employer with unproven email', gate.s === 400);

  // ---- password reset ----
  const rr = await client().post('/api/auth/reset/request', { email: 'e2e.cand@demo.test' }); ok('reset code issued (demo)', !!rr.j?.demo_code, rr.j?.error);
  const rs = await client().post('/api/auth/reset', { email: 'e2e.cand@demo.test', code: rr.j.demo_code, password: 'LocalTest-2027' }); ok('reset password', rs.s === 200);
  const stale = await c.get('/api/auth/me'); ok('old session logged out after reset', stale.j?.user === null);
  const relog = await client().post('/api/auth/login', { email: 'e2e.cand@demo.test', password: 'LocalTest-2027' }); ok('login with new password', relog.s === 200);

  // ---- google sign-in start (local, unconfigured -> graceful) ----
  const g = await client().post('/api/auth/google/start', { intent: 'login' });
  ok('google start handled (configured or graceful error)', [200, 400, 503].includes(g.s), `${g.s} ${JSON.stringify(g.j).slice(0, 90)}`);
  const cb = await fetch(B + '/api/auth/google/callback?state=bogus&code=x', { redirect: 'manual' });
  ok('google callback with bad state does not crash', cb.status < 500, cb.status);

  // ---- rings refresh after new high-risk check ----
  await client().post('/api/checks', { company: 'Wipro', recruiterPhone: '+91 90040 11223', interview: 'no', feeAsked: 'yes' });
  const rings = await client().get('/api/rings'); ok('rings still 3 after new sighting', rings.j?.rings?.length === 3);

  const failed = results.filter((r) => !r.pass);
  for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.info !== '' && r.info !== undefined ? `  [${r.info}]` : ''}`);
  console.log(`\n${results.length - failed.length}/${results.length} passed`);
})().catch((e) => { console.error('SCRIPT ERROR', e); for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}  ${r.info ?? ''}`); process.exit(1); });
