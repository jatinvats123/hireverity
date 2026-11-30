// Demo data. Run `npm run seed` to wipe and re-create.
// Demo logins (local test accounts only):
//   admin     admin@hireverity.test      / Admin@12345
//   employer  hr@nimbuslabs.example      / Employer@123   (verified company)
//   employer  talent@orbitfin.example    / Employer@123   (pending verification)
//   candidate aarav@demo.test            / Candidate@123  (has a registry offer: HV-DEMO-NMBS-0001)
const fs = require('fs');
const path = require('path');
const { db, run, get, DATA_DIR } = require('./db');
const U = require('./util');

const SCAM_TEMPLATE = `Dear Candidate, Congratulations! You have been selected for the post of Associate Software Engineer at our company after your resume shortlisting. No further interview is required. Your monthly salary will be Rs 45,000 plus benefits. To complete your onboarding you must pay a refundable laptop deposit of Rs 4,500 within 24 hours through Google Pay to the HR account. After payment kindly share the screenshot on WhatsApp to the HR team. Your joining kit, ID card and laptop will be couriered to your address. If the payment is not received your offer will be cancelled and the seat will be given to the next candidate. Regards, HR Recruitment Team.`;
const GULF_TEMPLATE = `Greetings from the recruitment team. You are selected for the post of hotel receptionist in a five star hotel in Dubai. Salary 3500 AED per month with free food and accommodation. You will travel on a visit visa and the company will convert it to an employment visa after arrival. Visa processing and medical charges of Rs 85,000 must be paid before ticket booking. Send passport copy and the payment today itself to confirm the seat.`;

function seed() {
  const { contentHash, letterText } = require('./trust');
  db.exec('BEGIN');
  const user = (role, name, email, pw, extra = {}) => Number(run(
    `INSERT INTO users (role,name,email,password_hash,phone,location,headline,skills,experience_years,notice_period,resume_text,salary_expectation,salary_visibility,dpdp_consent_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))`, role, name, email, U.hashPassword(pw), extra.phone || null, extra.location || null,
    extra.headline || null, extra.skills || null, extra.exp || 0, extra.notice || null, extra.resume || null, extra.salary || null, extra.vis || 'hidden').lastInsertRowid);
  const company = (owner, name, domain, regType, regId, status, desc) => Number(run(
    `INSERT INTO companies (owner_user_id,name,website,email_domain,reg_type,reg_id,status,description,verified_at) VALUES (?,?,?,?,?,?,?,?,CASE WHEN ?='verified' THEN datetime('now') END)`,
    owner, name, `https://${domain}`, domain, regType, regId, status, desc, status).lastInsertRowid);

  // On a hosted deploy (Render sets RENDER=true) never use the public demo admin password:
  // use ADMIN_PASSWORD if set, otherwise generate one and print it to the service logs.
  let adminPw = process.env.ADMIN_PASSWORD;
  if (!adminPw && process.env.RENDER) {
    adminPw = U.token(12);
    console.log(`[seed] Admin login: admin@hireverity.test / ${adminPw}  (set ADMIN_PASSWORD to choose your own)`);
  }
  user('admin', 'HireVerity Admin', 'admin@hireverity.test', adminPw || 'Admin@12345');
  const e1 = user('employer', 'Priya Menon', 'hr@nimbuslabs.example', 'Employer@123', { phone: '+91 80000 11111' });
  const e2 = user('employer', 'Rohit Bansal', 'careers@saffronretail.example', 'Employer@123');
  const e3 = user('employer', 'Dr. Meera Iyer', 'people@kestrelhealth.example', 'Employer@123');
  const e4 = user('employer', 'Kunal Shah', 'talent@orbitfin.example', 'Employer@123');
  const c1 = company(e1, 'Nimbus Labs Pvt Ltd', 'nimbuslabs.example', 'Private Limited (MCA/CIN)', 'U72900KA2019PTC123456', 'verified', 'Cloud infrastructure and developer tools company headquartered in Bengaluru.');
  const c2 = company(e2, 'Saffron Retail Ltd', 'saffronretail.example', 'GST-registered business', '29ABCDE1234F1ZW', 'verified', 'Omnichannel grocery and lifestyle retailer with 140 stores.');
  const c3 = company(e3, 'Kestrel Health LLP', 'kestrelhealth.example', 'LLP', 'AAB-1234', 'verified', 'Digital-first diagnostics and telehealth provider.');
  company(e4, 'Orbit Fintech', 'orbitfin.example', 'DPIIT-recognised startup', 'DIPP54321', 'pending', 'Payments startup (awaiting verification).');

  const cand = user('candidate', 'Aarav Sharma', 'aarav@demo.test', 'Candidate@123', {
    phone: '+91 90000 22222', location: 'Pune', headline: 'Backend engineer · Node.js, PostgreSQL, AWS', skills: 'node.js, javascript, postgresql, aws, docker, rest api',
    exp: 2, notice: '30', salary: 1200000, vis: 'band',
    resume: 'Aarav Sharma\naarav@demo.test | +91 90000 22222 | linkedin.com/in/aarav\nSUMMARY\nBackend engineer with 2 years building APIs.\nEXPERIENCE\n- Built payment reconciliation service handling 2M transactions/month\n- Reduced API latency by 35% by adding Redis caching\nEDUCATION\nB.Tech Computer Science, 2022\nSKILLS\nNode.js, PostgreSQL, AWS, Docker',
  });
  const cand2 = user('candidate', 'Sana Qureshi', 'sana@demo.test', 'Candidate@123', { location: 'Hyderabad', headline: 'Data analyst · SQL, Power BI', skills: 'sql, python, power bi, excel', exp: 1, notice: 'immediate' });

  const job = (c, title, loc, mode, type, min, max, exp, notice, skills, desc, ko = []) => Number(run(
    `INSERT INTO jobs (company_id,title,location,work_mode,job_type,salary_min,salary_max,experience_min,notice_period,skills,description,knockout) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    c, title, loc, mode, type, min, max, exp, notice, skills, desc, JSON.stringify(ko)).lastInsertRowid);
  const j1 = job(c1, 'Backend Engineer (Node.js)', 'Bengaluru', 'hybrid', 'full-time', 1000000, 1800000, 2, '30', 'node.js, postgresql, aws, docker',
    'Own core APIs for our developer platform. You will design services, write tests and run them in production on AWS.\n\nWhat you need:\n- 2+ years with Node.js\n- Solid SQL\n- Comfort with Docker and CI/CD',
    [{ q: 'Are you legally allowed to work in India?', expected: 'yes' }, { q: 'Do you have 2+ years of Node.js experience?', expected: 'yes' }]);
  job(c1, 'Frontend Engineer (React)', 'Remote (India)', 'remote', 'full-time', 900000, 1600000, 1, 'any', 'react, typescript, css', 'Build the dashboard used by 20k developers. React, TypeScript, accessibility.');
  job(c1, 'DevOps Intern', 'Bengaluru', 'onsite', 'internship', 300000, 360000, 0, 'immediate', 'linux, docker, bash', '6-month paid internship with a pre-placement offer track.');
  job(c2, 'Store Operations Manager', 'Mumbai', 'onsite', 'full-time', 600000, 900000, 3, '60', 'retail operations, inventory, team management', 'Run day-to-day operations for a flagship store with 40 staff.');
  job(c2, 'Data Analyst', 'Hyderabad', 'hybrid', 'full-time', 600000, 1000000, 1, '15', 'sql, python, power bi', 'Analyse sales and supply-chain data; build Power BI dashboards for category managers.',
    [{ q: 'Can you work from our Hyderabad office 3 days a week?', expected: 'yes' }]);
  job(c2, 'Customer Support Executive', 'Jaipur', 'onsite', 'full-time', 250000, 350000, 0, 'immediate', 'communication, hindi, english', 'Voice and chat support for our app customers. Freshers welcome. No fees of any kind are charged.');
  job(c3, 'Clinical Data Coordinator', 'Chennai', 'onsite', 'full-time', 450000, 700000, 1, '30', 'clinical research, excel, gcp', 'Coordinate data collection for diagnostic studies.');
  job(c3, 'Full Stack Developer', 'Remote (India)', 'remote', 'contract', 1200000, 2000000, 3, '15', 'node.js, react, mongodb', '12-month contract building our telehealth platform.');
  job(c3, 'Product Designer', 'Pune', 'hybrid', 'full-time', 1000000, 1500000, 2, '30', 'figma, user research, prototyping', 'Design patient and doctor experiences end to end.');

  run("INSERT INTO applications (job_id,candidate_id,status,answers,consent_at,notes) VALUES (?,?,?,?,datetime('now'),?)", j1, cand, 'offer', '["yes","yes"]', 'Strong system-design round.');
  run("INSERT INTO applications (job_id,candidate_id,status,answers,consent_at) VALUES (?,?,?,?,datetime('now'))", j1, cand2, 'applied', '["yes","no"]');

  // ---- Registry offers ----
  const offer = (c, coName, docId, name, email, designation, ctc, extra = {}) => {
    const o = { doc_id: docId, candidate_name: name, candidate_email: email, designation, department: extra.dept || 'Engineering', location: extra.loc || 'Bengaluru',
      joining_date: extra.join || '2027-01-04', ctc, currency: 'INR', offer_expiry: extra.exp || '2026-12-20', terms: '', issue_date: extra.issued || '2026-11-20', version: 1 };
    const id = Number(run(`INSERT INTO offers (doc_id,company_id,issued_by,candidate_name,candidate_email,designation,department,location,joining_date,ctc,currency,offer_expiry,terms,issue_date,version,content_hash,fingerprint,status,revoke_reason,candidate_response,benchmark_optin)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, o.doc_id, c, null, o.candidate_name, o.candidate_email, o.designation, o.department, o.location, o.joining_date, o.ctc,
    'INR', o.offer_expiry, '', o.issue_date, 1, contentHash(o, coName), JSON.stringify(U.fingerprint(letterText(o, coName), [o.candidate_name])),
    extra.status || 'active', extra.reason || null, extra.response || 'pending', extra.bench ? 1 : 0).lastInsertRowid);
    run('INSERT INTO offer_events (offer_id,type,detail) VALUES (?,?,?)', id, 'issued', 'Version 1 issued');
    if (extra.status === 'revoked') run('INSERT INTO offer_events (offer_id,type,detail) VALUES (?,?,?)', id, 'revoked', extra.reason);
    return id;
  };
  const o1 = offer(c1, 'Nimbus Labs Pvt Ltd', 'HV-DEMO-NMBS-0001', 'Aarav Sharma', 'aarav@demo.test', 'Backend Engineer', 1450000, { bench: true });
  offer(c1, 'Nimbus Labs Pvt Ltd', 'HV-DEMO-NMBS-0002', 'Ishita Rao', 'ishita@demo.test', 'Backend Engineer', 1300000, { bench: true, response: 'accepted' });
  offer(c1, 'Nimbus Labs Pvt Ltd', 'HV-DEMO-NMBS-0003', 'Vikram Patil', 'vikram@demo.test', 'Backend Engineer', 1650000, { bench: true, response: 'accepted' });
  offer(c1, 'Nimbus Labs Pvt Ltd', 'HV-DEMO-NMBS-0004', 'Neha Gupta', 'neha@demo.test', 'Backend Engineer', 1200000, { status: 'revoked', reason: 'Candidate failed background verification (education document mismatch).' });
  offer(c2, 'Saffron Retail Ltd', 'HV-DEMO-SAFR-0001', 'Sana Qureshi', 'sana@demo.test', 'Data Analyst', 750000, { bench: true, dept: 'Analytics', loc: 'Hyderabad' });
  offer(c2, 'Saffron Retail Ltd', 'HV-DEMO-SAFR-0002', 'Rahul Verma', 'rahul@demo.test', 'Data Analyst', 820000, { bench: true, dept: 'Analytics', loc: 'Hyderabad', response: 'accepted' });
  offer(c2, 'Saffron Retail Ltd', 'HV-DEMO-SAFR-0003', 'Pooja Nair', 'pooja@demo.test', 'Data Analyst', 900000, { bench: true, dept: 'Analytics', loc: 'Hyderabad', response: 'accepted' });
  run(`INSERT INTO salary_shares (offer_id,token,mode,recipient,purpose,expires_at) VALUES (?,?,?,?,?,datetime('now','+14 days'))`, o1, 'demo-share-hdfc-loan', 'band', 'HDFC Bank – personal loan desk', 'Income proof for loan application');

  // ---- Evidence-backed blacklist ----
  const ev = (rid, pid, kind, content) => {
    const buf = Buffer.from(content);
    const sha = U.sha256(buf);
    const rel = path.join('uploads', `${pid}-${sha.slice(0, 12)}`);
    fs.writeFileSync(path.join(DATA_DIR, rel), buf);
    run('INSERT INTO evidence (report_id,kind,filename,mime,size,sha256,stored_path) VALUES (?,?,?,?,?,?,?)', rid, kind, `${kind}.txt`, 'text/plain', buf.length, sha, rel);
  };
  const report = (pid, f, status = 'verified') => {
    const rid = Number(run(`INSERT INTO blacklist_reports (public_id,reporter_name,reporter_email,entity_company,entity_domain,entity_email,entity_phone,entity_upi,entity_person,scam_type,amount_lost,description,offer_text,fingerprint,status,verified_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,CASE WHEN ?='verified' THEN datetime('now','-3 days') END)`, pid, f.reporter, 'reporter@demo.test', f.company, f.domain || null, f.email || null, f.phone || null, f.upi || null, f.person || null,
    f.type, f.amount || 0, f.desc, f.text || null, f.text ? JSON.stringify(U.fingerprint(f.text)) : null, status, status).lastInsertRowid);
    for (const [k, c] of f.evidence) ev(rid, pid, k, c);
    return rid;
  };
  report('BL-DEMO-0001', { reporter: 'Victim A', company: 'TCS Hiring Desk', domain: 'tcs-careers-hr.in', email: 'tcs.hiring.desk@gmail.com', phone: '+91 98765 00011', upi: 'hrtcsjobs@ybl', person: 'Ankit (HR)',
    type: 'Advance-fee / laptop deposit', amount: 4500, text: SCAM_TEMPLATE,
    desc: 'Received an offer claiming to be from TCS without any interview. Was asked to pay a refundable laptop deposit of Rs 4,500 by UPI within 24 hours. After paying, the number blocked me.',
    evidence: [['payment_proof', 'UPI receipt: Rs 4,500 to hrtcsjobs@ybl, ref 33221144'], ['chat', 'WhatsApp chat export with +91 98765 00011 asking for deposit']] });
  report('BL-DEMO-0002', { reporter: 'Victim B', company: 'TCS Hiring Desk', email: 'tcs.hiring.desk@gmail.com', upi: 'hrtcsjobs@ybl', type: 'Advance-fee / laptop deposit', amount: 4500,
    desc: 'Same letter, same UPI ID. Paid Rs 4,500 for laptop deposit. Lost contact after payment. Filed complaint on cybercrime.gov.in.',
    evidence: [['offer_letter', 'Copy of fake offer letter (TCS logo, gmail sender)']] });
  report('BL-DEMO-0003', { reporter: 'Victim C', company: 'Global Gulf Manpower Consultants', domain: 'globalgulfjobs.co', email: 'visa@globalgulfjobs.co', phone: '+91 99887 76655',
    type: 'Overseas job / visit-visa trafficking', amount: 85000, text: GULF_TEMPLATE,
    desc: 'Promised a hotel job in Dubai, sent on a visit visa, asked for Rs 85,000 for visa and medical. Agency holds no MEA recruiting-agent licence.',
    evidence: [['payment_proof', 'Bank transfer receipt Rs 85,000'], ['screenshot', 'Visit visa copy and agent messages']] });
  report('BL-DEMO-0004', { reporter: 'Victim D', company: 'Quick Earn Tasks', phone: '+91 91234 56780', upi: 'taskpay.earn@paytm', type: 'Task / part-time job scam', amount: 12000,
    desc: 'Pending report: part-time like-and-subscribe tasks, then asked to pay for prepaid tasks.', evidence: [['chat', 'Telegram chat export']] }, 'pending');

  // ---- Fraud-ring demo data: reports that share phones / UPI IDs / domains / letter templates ----
  const ringReport = (pid, days, f) => { report(pid, f); run("UPDATE blacklist_reports SET created_at=datetime('now', ?), verified_at=datetime('now', ?) WHERE public_id=?", `-${days} days`, `-${Math.max(0, days - 1)} days`, pid); };
  const variant = (from, to) => SCAM_TEMPLATE.replace('Associate Software Engineer', to).replace('our company', from);
  // Ring: IT "laptop deposit" gang (impersonates TCS, Infosys, Wipro, Accenture)
  ringReport('BL-RING-1101', 35, { reporter: 'Victim E', company: 'Infosys Onboarding Cell', email: 'infosys.onboard.cell@gmail.com', phone: '+91 98765 00011', upi: 'infy.onboard@okaxis',
    type: 'Advance-fee / laptop deposit', amount: 5500, text: variant('Infosys', 'Systems Engineer Trainee'),
    desc: 'Got an Infosys offer on WhatsApp without interview. Asked Rs 5,500 for laptop and ID card. Same phone number as the TCS scam reports.', evidence: [['payment_proof', 'UPI receipt to infy.onboard@okaxis'], ['chat', 'WhatsApp export']] });
  ringReport('BL-RING-1102', 21, { reporter: 'Victim F', company: 'Wipro Talent Desk', domain: 'wipro-hr-careers.in', email: 'offers@wipro-hr-careers.in', phone: '+91 90040 11223', upi: 'infy.onboard@okaxis',
    type: 'Advance-fee / laptop deposit', amount: 6000, text: variant('Wipro', 'Project Engineer'),
    desc: 'Wipro offer from a lookalike domain. Paid Rs 6,000 "refundable training fee" to a UPI ID named infy.onboard.', evidence: [['offer_letter', 'Fake Wipro letter PDF'], ['payment_proof', 'GPay screenshot']] });
  ringReport('BL-RING-1103', 9, { reporter: 'Victim G', company: 'Accenture HR Joining Team', email: 'accenture.joining@outlook.com', phone: '+91 90040 11223',
    type: 'Advance-fee / laptop deposit', amount: 3500, text: variant('Accenture', 'Associate Software Engineer'),
    desc: 'Accenture "joining kit" fee of Rs 3,500. Same number as the Wipro report.', evidence: [['chat', 'Call log and WhatsApp messages']] });
  // Ring: Gulf visit-visa trafficking
  ringReport('BL-RING-2101', 30, { reporter: 'Victim H', company: 'Emirates Hospitality Recruitment', domain: 'gulfstarmanpower.co', email: 'jobs@gulfstarmanpower.co', phone: '+91 99887 76655',
    type: 'Overseas job / visit-visa trafficking', amount: 120000, text: GULF_TEMPLATE.replace('hotel receptionist', 'airport hospitality staff'),
    desc: 'Promised Emirates hospitality job, visit visa, Rs 1.2 lakh for visa and medical. Same phone as Global Gulf Manpower.', evidence: [['payment_proof', 'NEFT receipts'], ['screenshot', 'Visa copy']] });
  ringReport('BL-RING-2102', 12, { reporter: 'Victim I', company: 'Qatar Airways Ground Staff Hiring', domain: 'gulfstarmanpower.co', email: 'qatar@gulfstarmanpower.co',
    type: 'Overseas job / visit-visa trafficking', amount: 95000,
    desc: 'Qatar Airways ground staff job via the same gulfstarmanpower.co domain. Paid Rs 95,000. No RA licence.', evidence: [['payment_proof', 'Bank transfer receipt']] });
  // Ring: task / part-time scam
  ringReport('BL-RING-3101', 18, { reporter: 'Victim J', company: 'Quick Earn Tasks', phone: '+91 91234 56780', upi: 'taskpay.earn@paytm',
    type: 'Task / part-time job scam', amount: 12000, desc: 'Like-and-subscribe tasks, then "prepaid tasks" requiring deposits. Lost Rs 12,000.', evidence: [['chat', 'Telegram chat export']] });
  ringReport('BL-RING-3102', 7, { reporter: 'Victim K', company: 'YouTube Like & Earn', phone: '+91 93330 22110', upi: 'taskpay.earn@paytm',
    type: 'Task / part-time job scam', amount: 18500, desc: 'Work-from-home YouTube liking job, then asked to "unlock" earnings with deposits.', evidence: [['payment_proof', 'Paytm history']] });
  ringReport('BL-RING-3103', 3, { reporter: 'Victim L', company: 'Amazon Part-time Reviewer', phone: '+91 93330 22110',
    type: 'Task / part-time job scam', amount: 9000, desc: 'Amazon product-review part-time job on Telegram; same handler number.', evidence: [['chat', 'Telegram export']] });

  // Prior checker submissions, so duplicate/reused-offer detection has history to match against
  const prior = (pid, name, email, text, verdict, score) => run(`INSERT INTO checks (public_id,company_name,candidate_name,candidate_email,input,fingerprint,verdict,score,signals,created_at)
    VALUES (?,?,?,?,?,?,?,?,?,datetime('now','-2 days'))`, pid, 'TCS', name, email, '{}', JSON.stringify(U.fingerprint(text, [name])), verdict, score, '[]');
  prior('VC-DEMO-0001', 'Rakesh Kumar', 'rakesh@demo.test', SCAM_TEMPLATE, 'high', 90);
  prior('VC-DEMO-0002', 'Divya Singh', 'divya@demo.test', SCAM_TEMPLATE, 'high', 88);
  // Unreported "sightings": high-risk checks whose identifiers lead into a ring
  const sighting = (pid, company, input, days) => run(`INSERT INTO checks (public_id,company_name,candidate_name,input,fingerprint,verdict,score,signals,created_at)
    VALUES (?,?,?,?,?,'high',90,'[]',datetime('now', ?))`, pid, company, 'Anonymous', JSON.stringify(input), input.offerText ? JSON.stringify(U.fingerprint(input.offerText)) : null, `-${days} days`);
  sighting('VC-DEMO-0101', 'Wipro', { recruiterPhone: '+91 90040 11223', offerText: '' }, 5);
  sighting('VC-DEMO-0102', 'Infosys', { recruiterEmail: 'infosys.onboard.cell@gmail.com', offerText: '' }, 2);
  sighting('VC-DEMO-0103', 'Emirates', { recruiterEmail: 'hr@gulfstarmanpower.co', offerText: '' }, 1);
  sighting('VC-DEMO-0104', 'Amazon', { recruiterPhone: '+91 93330 22110', offerText: '' }, 1);

  // Demo accounts and reports have already proven their email; Orbit Fintech's owner has not (to demo the OTP gate)
  run("UPDATE users SET email_verified=1 WHERE email != 'talent@orbitfin.example'");
  run('UPDATE blacklist_reports SET reporter_verified=1');
  run("UPDATE blacklist_reports SET created_at=datetime('now','-40 days') WHERE public_id IN ('BL-DEMO-0001','BL-DEMO-0002')");
  run("UPDATE blacklist_reports SET created_at=datetime('now','-50 days') WHERE public_id='BL-DEMO-0003'");
  run("UPDATE blacklist_reports SET created_at=datetime('now','-4 days') WHERE public_id='BL-DEMO-0004'");
  const log = (type, ref, action, from, to, note, ago) => run(`INSERT INTO moderation_log (subject_type,subject_ref,action,from_status,to_status,public_note,created_at)
    VALUES (?,?,?,?,?,?,datetime('now', ?))`, type, ref, action, from, to, note, ago);
  for (const n of ['Nimbus Labs Pvt Ltd', 'Saffron Retail Ltd', 'Kestrel Health LLP']) log('employer', n, 'verified', 'pending', 'verified', 'Registration reviewed; company email ownership proven by OTP', '-20 days');
  for (const id of ['BL-DEMO-0001', 'BL-DEMO-0002', 'BL-DEMO-0003', 'BL-DEMO-0004']) log('blacklist_report', id, 'submitted', null, 'pending', 'Evidence attached; reporter email verified', '-4 days');
  for (const id of ['BL-DEMO-0001', 'BL-DEMO-0002', 'BL-DEMO-0003']) log('blacklist_report', id, 'verified', 'pending', 'verified', 'Evidence reviewed; published', '-3 days');
  for (const id of ['BL-RING-1101', 'BL-RING-1102', 'BL-RING-1103', 'BL-RING-2101', 'BL-RING-2102', 'BL-RING-3101', 'BL-RING-3102', 'BL-RING-3103']) log('blacklist_report', id, 'verified', 'pending', 'verified', 'Evidence reviewed; published', '-2 days');

  run("INSERT INTO grievances (ticket,category,name,email,description) VALUES ('GRV-DEMO-0001','Scam / Fake Job / Fraudulent Recruiter','Test User','user@demo.test','Recruiter on WhatsApp asking for registration fee in the name of a verified company.')");
  db.exec('COMMIT');
  console.log('Seeded demo data.');
}

if (require.main === module) {
  if (process.argv.includes('--reset')) {
    db.exec('CREATE TABLE IF NOT EXISTS xray_cache (hash TEXT PRIMARY KEY, result TEXT NOT NULL, created_at TEXT)');
    for (const t of ['xray_cache', 'otps', 'moderation_log', 'share_access', 'salary_shares', 'offer_events', 'offers', 'evidence', 'disputes', 'blacklist_reports', 'checks', 'grievances', 'saved_jobs', 'applications', 'jobs', 'companies', 'sessions', 'google_auth_attempts', 'users']) db.exec(`DELETE FROM ${t}`);
    db.exec("DELETE FROM sqlite_sequence");
    for (const f of fs.readdirSync(path.join(DATA_DIR, 'uploads'))) fs.unlinkSync(path.join(DATA_DIR, 'uploads', f));
  }
  if (!get('SELECT id FROM users LIMIT 1')) seed(); else console.log('Data exists; use --reset to re-seed.');
}
module.exports = { seed, SCAM_TEMPLATE, GULF_TEMPLATE };
