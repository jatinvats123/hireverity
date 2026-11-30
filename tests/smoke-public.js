// Public (no-login) smoke test of a HireVerity deployment.
// Usage: npm run test:smoke   (or: node tests/smoke-public.js https://hireverity.onrender.com)
const B = process.argv[2] || 'https://hireverity.onrender.com';
const results = [];
const ok = (name, cond, info = '') => results.push({ name, pass: !!cond, info });
const H = { 'content-type': 'application/json', 'X-HV': '1' };
const get = async (p) => { const r = await fetch(B + p); let j = null; try { j = await r.json(); } catch {} return { s: r.status, j }; };
const post = async (p, body, h = H) => { const r = await fetch(B + p, { method: 'POST', headers: h, body: JSON.stringify(body) }); let j = null; try { j = await r.json(); } catch {} return { s: r.status, j }; };

(async () => {
  // pages
  for (const p of ['/', '/jobs', '/job?id=1', '/check', '/verify', '/xray', '/rings', '/blacklist', '/transparency', '/salary', '/ats', '/trust', '/employers', '/login', '/register', '/share?t=demo-share-hdfc-loan', '/letter', '/dashboard', '/admin']) {
    const r = await fetch(B + p); ok(`page ${p}`, r.status === 200, r.status);
  }
  const n404 = await fetch(B + '/definitely-missing'); ok('404 page', n404.status === 404, n404.status);

  const cfg = await get('/api/config'); ok('config', cfg.s === 200, JSON.stringify(cfg.j));
  const st = await get('/api/stats'); ok('stats', st.s === 200 && st.j.jobs > 0, JSON.stringify(st.j));

  // jobs
  const jobs = await get('/api/jobs'); ok('jobs list', jobs.s === 200 && jobs.j.jobs.length >= 9, jobs.j?.jobs?.length);
  const f = await get('/api/jobs?work_mode=remote&verified=1'); ok('jobs filter remote+verified', f.s === 200 && f.j.jobs.every((x) => x.work_mode === 'remote' && x.company_verified), f.j?.jobs?.length);
  const jd = await get('/api/jobs/1'); ok('job detail + knockout', jd.s === 200 && jd.j.job.knockout.length === 2, jd.j?.job?.title);

  // registry verify
  const v = await get('/api/verify/HV-DEMO-NMBS-0001'); ok('verify active letter (salary hidden)', v.j?.found && v.j.status === 'active' && /Private/.test(v.j.salary), v.j?.status);
  const vn = await get('/api/verify/HV-DEMO-NMBS-0001?name=Aarav%20Sharma'); ok('verify name match', vn.j?.name_match === true);
  const vw = await get('/api/verify/HV-DEMO-NMBS-0001?name=Someone%20Else'); ok('verify name mismatch', vw.j?.name_match === false);
  const vr = await get('/api/verify/HV-DEMO-NMBS-0004'); ok('verify revoked letter', vr.j?.status === 'revoked');
  const vx = await get('/api/verify/HV-FAKE-1234-ABCD'); ok('verify fake id not found', vx.j?.found === false);

  // tamper
  const tam = await post('/api/verify/file', { text: 'Dear Aarav Sharma, position of Engineering Manager at Nimbus Labs Pvt Ltd, Bengaluru. Joining 2027-01-04. Annual CTC: INR 45,00,000. ID HV-DEMO-NMBS-0001' });
  ok('tamper detected (designation+CTC)', tam.j?.verdict === 'tampered' && tam.j.comparison.fields.filter((x) => x.status === 'mismatch').length === 2, tam.j?.verdict);
  const good = await post('/api/verify/file', { text: 'Dear Aarav Sharma, position of Backend Engineer at Nimbus Labs Pvt Ltd, Bengaluru. Joining 2027-01-04. Annual CTC: INR 14,50,000. ID HV-DEMO-NMBS-0001' });
  ok('untampered content matches', good.j?.verdict === 'content_matches', good.j?.verdict);

  // salary share + benchmarks
  const sh = await get('/api/share/demo-share-hdfc-loan'); ok('salary share link (band)', sh.j?.valid && /LPA/.test(sh.j.salary), sh.j?.salary || sh.j?.reason);
  const bm = await get('/api/salary/benchmarks'); ok('salary benchmarks', bm.s === 200 && bm.j.benchmarks.length >= 2, bm.j?.benchmarks?.length);

  // scam checker
  const fake = await post('/api/checks', { company: 'TCS', recruiterEmail: 'tcs.hiring.desk@gmail.com', interview: 'no', feeAsked: 'yes', offerText: 'pay refundable laptop deposit to hrtcsjobs@ybl within 24 hours' });
  ok('scam check fake -> high', fake.j?.verdict === 'high', `${fake.j?.verdict} ${fake.j?.score}`);
  ok('scam check flags blacklist', fake.j?.signals?.some((s) => /blacklist/i.test(s.title)));
  ok('scam check flags fraud ring', fake.j?.signals?.some((s) => /Fraud Ring/.test(s.title)));
  const rep = await get(`/api/checks/${fake.j?.id}`); ok('check report shareable', rep.s === 200 && rep.j.id === fake.j?.id);
  const gen = await post('/api/checks', { company: 'Nimbus Labs Pvt Ltd', recruiterEmail: 'hr@nimbuslabs.example', interview: 'yes', feeAsked: 'no', urgency: 'normal', docId: 'HV-DEMO-NMBS-0001', candidateName: 'Aarav Sharma' });
  ok('scam check genuine -> not high', gen.j && gen.j.verdict !== 'high', `${gen.j?.verdict} ${gen.j?.score}`);

  // blacklist + transparency
  const bl = await get('/api/blacklist?q=hrtcsjobs@ybl'); ok('blacklist search by UPI', bl.j?.results?.length >= 2, bl.j?.results?.length);
  const bd = await get('/api/blacklist/BL-DEMO-0001'); ok('blacklist case detail', bd.s === 200 && bd.j.evidence.length >= 1);
  const noOtp = await post('/api/blacklist/reports', { reporterName: 'x', reporterEmail: 'x@demo.test', company: 'X', description: 'a'.repeat(50), declaration: true, evidence: [{ name: 'a.txt', mime: 'text/plain', base64: Buffer.from('x').toString('base64') }] });
  ok('report without OTP is refused', noOtp.s === 400 && /verify your email/i.test(noOtp.j?.error), noOtp.j?.error);
  const tr = await get('/api/transparency'); ok('transparency report', tr.s === 200 && tr.j.log.length > 0, `log=${tr.j?.log?.length}`);

  // rings
  const rings = await get('/api/rings'); ok('ring radar (3 rings)', rings.j?.rings?.length === 3, `${rings.j?.engine} rings=${rings.j?.rings?.length}`);
  ok('ring engine is neo4j', rings.j?.engine === 'neo4j', rings.j?.engine);
  const lk = await get('/api/rings/lookup?q=' + encodeURIComponent('+91 90040 11223')); ok('ring lookup by phone', lk.j?.ring?.number >= 1);
  const lkn = await get('/api/rings/lookup?q=9999999999'); ok('ring lookup unknown -> none', lkn.j?.ring === null);

  // xray (rules path; AI may add findings)
  const xr = await post('/api/xray', { text: 'Dear Candidate, pay refundable laptop deposit to hrtcsjobs@ybl within 24 hours. CIN: U72900KA2019PTC12345 GSTIN 29ABCDE1234F1Z5' });
  ok('x-ray text-only -> high with CIN/GSTIN', xr.j?.verdict === 'high' && xr.j.findings.some((x) => /GSTIN/.test(x.title)) && xr.j.findings.some((x) => /CIN/.test(x.title)), `${xr.j?.verdict} ${xr.j?.findings?.length}`);

  // ATS + grievance
  const ats = await post('/api/tools/ats', { resume: 'John Doe john@x.com +91 9999999999\nEXPERIENCE\n- Built APIs serving 1M users\n- Reduced costs by 30%\nEDUCATION\nBTech\nSKILLS\nNode, SQL, Docker plus more text to pass the minimum length check easily', jd: 'Node.js SQL Docker AWS backend' });
  ok('ATS checker', ats.s === 200 && typeof ats.j.score === 'number', ats.j?.score);

  // security
  const csrf1 = await post('/api/auth/login', {}, { 'content-type': 'application/json' }); ok('CSRF: missing header blocked', csrf1.s === 403);
  const csrf2 = await post('/api/auth/login', {}, { ...H, Origin: 'https://evil.example' }); ok('CSRF: foreign origin blocked', csrf2.s === 403);
  const me = await get('/api/auth/me'); ok('auth/me anonymous', me.s === 200 && me.j.user === null);
  const adm = await get('/api/admin/overview'); ok('admin API needs login', adm.s === 401);
  const off = await get('/api/me/offers'); ok('my offers needs login', off.s === 401);

  const failed = results.filter((r) => !r.pass);
  for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.info !== '' ? `  [${r.info}]` : ''}`);
  console.log(`\n${results.length - failed.length}/${results.length} passed`);
})().catch((e) => { console.error('SCRIPT ERROR', e); process.exit(1); });
