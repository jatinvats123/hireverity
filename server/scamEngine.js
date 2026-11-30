// Verity Check: multi-signal job-offer scam risk engine.
// Every signal carries a pillar, severity, weight, explanation and advice so the
// result is explainable (no black-box score).
const dns = require('dns').promises;
const { all, get } = require('./db');
const U = require('./util');
const { compareWithRegistry } = require('./tamper');

const LIVE = process.env.OFFLINE !== '1';

const FREE_MAIL = new Set(['gmail.com', 'yahoo.com', 'yahoo.co.in', 'hotmail.com', 'outlook.com', 'live.com', 'rediffmail.com',
  'aol.com', 'icloud.com', 'protonmail.com', 'proton.me', 'yandex.com', 'mail.com', 'gmx.com', 'zoho.com', 'ymail.com', 'tutanota.com']);
const DISPOSABLE = new Set(['mailinator.com', 'tempmail.com', 'guerrillamail.com', '10minutemail.com', 'yopmail.com', 'temp-mail.org', 'sharklasers.com']);

// Frequently impersonated employers -> official domains
const BRANDS = {
  tcs: ['tcs.com'], 'tata consultancy': ['tcs.com'], infosys: ['infosys.com'], wipro: ['wipro.com'],
  accenture: ['accenture.com'], cognizant: ['cognizant.com'], hcl: ['hcltech.com', 'hcl.com'],
  'tech mahindra': ['techmahindra.com'], capgemini: ['capgemini.com'], deloitte: ['deloitte.com'],
  amazon: ['amazon.com', 'amazon.in', 'amazon.jobs'], google: ['google.com'], microsoft: ['microsoft.com'],
  flipkart: ['flipkart.com'], reliance: ['ril.com', 'jio.com', 'relianceretail.com'], ibm: ['ibm.com'],
  emirates: ['emirates.com', 'emiratesgroupcareers.com'], 'qatar airways': ['qatarairways.com', 'qatarairways.com.qa'],
  'air india': ['airindia.com'], indigo: ['goindigo.in'], hdfc: ['hdfcbank.com', 'hdfc.com'], icici: ['icicibank.com'],
  'l&t': ['larsentoubro.com', 'lntinfotech.com', 'ltimindtree.com'], zomato: ['zomato.com'], swiggy: ['swiggy.in'],
};

const FEE_WORDS = ['registration fee', 'security deposit', 'laptop deposit', 'refundable', 'processing fee', 'training fee',
  'training charges', 'gate pass', 'documentation charge', 'document charges', 'verification fee', 'kit fee', 'uniform charges',
  'visa processing', 'medical fee', 'medical charges', 'insurance charges', 'id card charges', 'onboarding fee', 'courier charges',
  'pay the amount', 'deposit the amount', 'transfer the amount', 'caution deposit', 'bond amount', 'training bond'];
const PAY_APPS = ['google pay', 'gpay', 'phonepe', 'paytm', 'bhim', 'upi id', 'scan the qr', 'account number', 'ifsc'];
const URGENCY_WORDS = ['within 24 hours', 'within 12 hours', 'today itself', 'immediately', 'urgent', 'last date today',
  'limited seats', 'offer will be cancelled', 'offer will be withdrawn', 'within 2 hours', 'asap'];
const SHADOW_WORDS = ['whatsapp', 'telegram', 'signal app'];
const TOO_GOOD = ['no interview', 'without interview', 'direct joining', 'guaranteed job', '100% placement', 'work from home and earn',
  'part time job', 'daily payment', 'earn per day', 'like and subscribe', 'task based', 'prepaid task'];
const LOW_SKILL_ROLES = /(data entry|typing|form filling|copy paste|back office|part.?time|work from home|telecaller|packing|helper|fresher)/i;
const UPI_RE = /\b[a-z0-9._-]{2,}@(okaxis|oksbi|okhdfcbank|okicici|ybl|paytm|upi|ibl|axl|apl|fbl|axisbank|sbi|kotak|icici|hdfcbank|jupiteraxis|freecharge)\b/gi;
const DOCID_RE = /\bHV-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b/g;

const SEV_WEIGHT = { critical: 45, high: 25, medium: 12, low: 5, info: 0 };

function parseMoneyToAnnual(raw) {
  if (!raw) return null;
  const s = String(raw).toLowerCase().replace(/,/g, '');
  const m = s.match(/(\d+(?:\.\d+)?)\s*(lpa|lakh|lac|l\b|k\b|cr|crore)?/);
  if (!m) return null;
  let v = parseFloat(m[1]);
  const unit = m[2] || '';
  if (/lpa|lakh|lac|^l$/.test(unit)) v *= 100000;
  else if (/cr|crore/.test(unit)) v *= 10000000;
  else if (unit === 'k') v *= 1000;
  const monthly = /month|pm|p\.m|\/m|per month|monthly/.test(s);
  if (monthly) v *= 12;
  else if (!/lpa|lakh|lac|annum|year|pa|ctc|cr/.test(s) && v < 200000) v *= 12; // small bare number -> likely monthly
  return Math.round(v);
}

async function withTimeout(p, ms) {
  return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]);
}
async function mxRecords(domain) {
  try { return await withTimeout(dns.resolveMx(domain), 3000); } catch (e) { return e.code === 'ENOTFOUND' || e.code === 'ENODATA' ? [] : null; }
}
async function domainAgeDays(domain) {
  try {
    const res = await withTimeout(fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { accept: 'application/rdap+json' } }), 4500);
    if (!res.ok) return null;
    const j = await res.json();
    const reg = (j.events || []).find((e) => e.eventAction === 'registration');
    if (!reg) return null;
    return Math.floor((Date.now() - new Date(reg.eventDate).getTime()) / 86400000);
  } catch { return null; }
}

// ---------- blacklist lookup (used by checker + public search) ----------
function blacklistMatches({ company, domain, email, phone, upi }, statuses = ['verified']) {
  const rows = all(`SELECT * FROM blacklist_reports WHERE status IN (${statuses.map(() => '?').join(',')})`, ...statuses);
  const nc = U.normCompany(company); const nd = U.rootDomain(domain); const ne = U.normEmail(email);
  const np = U.normPhone(phone); const nu = (Array.isArray(upi) ? upi : [upi]).map(U.normUpi).filter(Boolean);
  const hits = [];
  for (const r of rows) {
    const why = [];
    if (ne && U.normEmail(r.entity_email) === ne) why.push('email');
    if (nd && r.entity_domain && U.rootDomain(r.entity_domain) === nd) why.push('domain');
    if (np && np.length >= 10 && U.normPhone(r.entity_phone) === np) why.push('phone');
    if (nu.length && r.entity_upi && nu.includes(U.normUpi(r.entity_upi))) why.push('UPI');
    if (nc && nc.length >= 4 && U.normCompany(r.entity_company) === nc) why.push('company name');
    if (why.length) hits.push({ report: r, why });
  }
  return hits;
}

async function analyze(input) {
  const signals = [];
  const add = (pillar, severity, title, detail, advice) => signals.push({ pillar, severity, title, detail, advice: advice || '' });
  const good = (pillar, title, detail) => signals.push({ pillar, severity: 'positive', title, detail, advice: '' });

  const text = String(input.offerText || '');
  const lower = text.toLowerCase();
  const company = String(input.company || '').trim();
  const companyLower = company.toLowerCase();
  const email = U.normEmail(input.recruiterEmail);
  const emailDomain = U.domainOf(email);
  const site = U.domainOf(input.website);
  const overseas = input.country && input.country !== 'India';
  let evidencePoints = 0; // how much usable input we got
  if (company) evidencePoints++; if (email) evidencePoints += 2; if (text.length > 80) evidencePoints += 2;
  if (input.fileHash) evidencePoints++; if (input.interview) evidencePoints++; if (input.feeAsked) evidencePoints++;
  if (input.recruiterPhone) evidencePoints++; if (site) evidencePoints++;

  // ===== Pillar 1: Entity & domain =====
  const verifiedCo = company ? all("SELECT * FROM companies WHERE status='verified'").find((c) =>
    U.normCompany(c.name) === U.normCompany(company) || (emailDomain && U.rootDomain(c.email_domain) === U.rootDomain(emailDomain))) : null;
  if (verifiedCo) {
    if (!emailDomain || U.rootDomain(verifiedCo.email_domain) === U.rootDomain(emailDomain)) {
      good('Entity & Domain', 'Employer is verified on HireVerity', `${verifiedCo.name} passed registration (${verifiedCo.reg_type || 'CIN/GSTIN'}) screening and uses the domain @${verifiedCo.email_domain}.`);
    } else {
      add('Entity & Domain', 'high', 'Email domain does not match the verified employer',
        `${verifiedCo.name} is verified with the domain @${verifiedCo.email_domain}, but this recruiter wrote from @${emailDomain}.`,
        `Contact ${verifiedCo.name} through its official website or @${verifiedCo.email_domain} and ask whether this recruiter exists.`);
    }
  }

  // brand impersonation / lookalike domains
  for (const [brand, domains] of Object.entries(BRANDS)) {
    const nameHit = companyLower.includes(brand) || (lower && new RegExp(`\\b${brand.replace(/[&]/g, '\\&')}\\b`).test(lower) && !company);
    const checkDomains = [emailDomain, site].filter(Boolean);
    for (const d of checkDomains) {
      const root = U.rootDomain(d);
      const official = domains.some((od) => root === U.rootDomain(od));
      const brandToken = brand.replace(/[^a-z]/g, '');
      if (!official && root.replace(/[^a-z]/g, '').includes(brandToken) && brandToken.length >= 3) {
        add('Entity & Domain', 'critical', 'Lookalike domain impersonating a known employer',
          `"${d}" contains "${brand}" but is not an official ${brand.toUpperCase()} domain (${domains.join(', ')}).`,
          'Scammers register lookalike domains. Only trust offers from the official domain.');
      } else if (!official && nameHit && !FREE_MAIL.has(root) && d === emailDomain) {
        add('Entity & Domain', 'high', `Claims to be ${brand.toUpperCase()} but uses a different domain`,
          `${brand.toUpperCase()} hires from ${domains.join(', ')}; this offer uses @${d}.`,
          `Check the role on ${brand.toUpperCase()}'s official careers page.`);
      }
    }
    if (nameHit && emailDomain && FREE_MAIL.has(emailDomain)) {
      add('Comms & Finance', 'critical', `Large employer (${brand.toUpperCase()}) using free webmail`,
        `Large employers never send offers from @${emailDomain}.`, 'Treat as an impersonation attempt unless confirmed by the official HR team.');
    }
  }

  if (emailDomain && site && !FREE_MAIL.has(emailDomain) && U.rootDomain(emailDomain) !== U.rootDomain(site)) {
    add('Entity & Domain', 'medium', 'Recruiter email and company website are on different domains',
      `Email is @${emailDomain} but the website is ${site}.`, 'Genuine HR email usually matches the company website domain.');
  }

  const live = {};
  const reservedTld = /\.(example|test|local|localhost|invalid)$/.test(emailDomain);
  if (LIVE && emailDomain && !FREE_MAIL.has(emailDomain) && !reservedTld) {
    const [mx, age] = await Promise.all([mxRecords(emailDomain), domainAgeDays(U.rootDomain(emailDomain))]);
    live.mx = mx; live.domainAgeDays = age;
    if (Array.isArray(mx) && mx.length === 0) {
      add('Entity & Domain', 'high', 'Email domain cannot receive mail (no MX records)',
        `@${emailDomain} has no mail servers configured — a real HR department could not receive your reply.`, 'Do not proceed until verified.');
    } else if (Array.isArray(mx) && mx.length) {
      const hosts = mx.map((m) => m.exchange).join(', ');
      good('Entity & Domain', 'Email domain has working mail servers', `MX: ${hosts.slice(0, 120)}`);
    }
    if (age !== null && age < 90) {
      add('Entity & Domain', 'critical', `Domain registered only ${age} days ago`,
        `${U.rootDomain(emailDomain)} is very new. Scam operations commonly register fresh domains for each campaign.`, 'Very high caution.');
    } else if (age !== null && age < 365) {
      add('Entity & Domain', 'medium', `Domain is less than a year old (${age} days)`, 'New companies exist, but verify registration (CIN/GSTIN) independently.');
    } else if (age !== null) {
      good('Entity & Domain', 'Established domain', `${U.rootDomain(emailDomain)} was registered ${Math.floor(age / 365)} year(s) ago.`);
    }
  }

  // ===== Pillar 3: Communication & finance =====
  if (emailDomain && DISPOSABLE.has(emailDomain)) {
    add('Comms & Finance', 'critical', 'Disposable / temporary email address', `@${emailDomain} is a throwaway inbox service.`, 'No legitimate recruiter uses this.');
  } else if (emailDomain && FREE_MAIL.has(emailDomain) && !signals.some((s) => s.title.includes('free webmail'))) {
    add('Comms & Finance', 'high', 'Recruiter uses free webmail', `Offer sent from @${emailDomain} instead of a company domain.`,
      'Ask for the offer from an official company email address.');
  } else if (emailDomain && !FREE_MAIL.has(emailDomain)) {
    good('Comms & Finance', 'Corporate email domain', `Recruiter writes from @${emailDomain}.`);
  }

  const feeHits = FEE_WORDS.filter((w) => lower.includes(w));
  if (input.feeAsked === 'yes') {
    add('Comms & Finance', 'critical', 'You were asked to pay money',
      `Reported fee: ${input.feeDetails || 'amount not specified'}. Genuine employers never charge candidates for jobs, laptops, training or documents.`,
      'Do not pay. Report the recruiter and keep payment/chat screenshots as evidence.');
  }
  if (feeHits.length) {
    add('Comms & Finance', input.feeAsked === 'yes' ? 'high' : 'critical', 'Offer text mentions fees or deposits',
      `Found: ${feeHits.slice(0, 6).map((w) => `“${w}”`).join(', ')}.`, 'Advance-fee requests are the #1 sign of a fake offer.');
  }
  const payHits = PAY_APPS.filter((w) => lower.includes(w));
  const upis = [...new Set((text.match(UPI_RE) || []).map((u) => u.toLowerCase()))];
  if (upis.length) {
    add('Comms & Finance', 'critical', 'Personal UPI ID found in the offer',
      `UPI: ${upis.join(', ')}. Companies do not collect money from candidates via personal UPI.`, 'Never transfer money to an individual for a job.');
  } else if (payHits.length && (feeHits.length || input.feeAsked === 'yes')) {
    add('Comms & Finance', 'high', 'Payment instructions present', `Found: ${payHits.join(', ')}.`, 'Do not pay.');
  }

  const shadow = input.channel === 'whatsapp_only' || input.channel === 'telegram_only'
    || (SHADOW_WORDS.some((w) => lower.includes(w)) && !email);
  if (shadow) {
    add('Comms & Finance', 'high', 'Hiring run only over WhatsApp/Telegram', 'There is no official email trail for this offer.',
      'Insist on an official email and a video interview with the hiring team.');
  }
  const urgHits = URGENCY_WORDS.filter((w) => lower.includes(w));
  if (input.urgency === 'urgent' || urgHits.length) {
    add('Comms & Finance', 'medium', 'Pressure to decide or pay urgently',
      urgHits.length ? `Found: ${urgHits.map((w) => `“${w}”`).join(', ')}.` : 'You reported a 12–24 hour deadline.',
      'Artificial deadlines stop you from verifying. Legit offers give reasonable time.');
  }
  const tg = TOO_GOOD.filter((w) => lower.includes(w));
  if (tg.length) add('Comms & Finance', 'high', 'Too-good-to-be-true / task-scam language', `Found: ${tg.map((w) => `“${w}”`).join(', ')}.`);

  if (input.interview === 'no') {
    add('Comms & Finance', 'high', 'No structured interview', 'You were selected without any technical/HR interview.',
      'Real employers interview candidates before making an offer.');
  } else if (input.interview === 'yes') {
    good('Comms & Finance', 'Structured interview completed', 'You attended interview rounds before the offer.');
  }

  // ===== Pillar 4: Statutory & compensation =====
  const annual = parseMoneyToAnnual(input.compensation);
  if (annual) {
    if (LOW_SKILL_ROLES.test(input.jobTitle || '') && annual > 600000) {
      add('Statutory', 'high', 'Unrealistic pay for the role', `${input.jobTitle} paying ≈₹${(annual / 100000).toFixed(1)} LPA is far above market.`,
        'Unusually high pay for entry-level work is a common lure.');
    }
    if (!overseas && annual < 150000) {
      add('Statutory', 'low', 'Pay may be below statutory minimum wage', `≈₹${annual.toLocaleString('en-IN')}/year.`, 'Check your state minimum-wage notification.');
    }
  }
  if (overseas) {
    if (input.visa === 'tourist') {
      add('Statutory', 'critical', 'Tourist/visit visa offered for employment',
        'Working on a visit visa is illegal in most countries; the MEA repeatedly warns about this trafficking pattern.',
        'Only travel on a proper employment visa. Verify the agent on emigrate.gov.in.');
    } else if (input.visa === 'unclear') {
      add('Statutory', 'medium', 'Visa type not specified for an overseas job', 'You should know the exact work-visa category before travelling.');
    } else if (input.visa === 'work') good('Statutory', 'Proper work visa promised', 'Confirm the visa in writing before travel.');
    if (input.recruiterName && !input.agencyLicence) {
      add('Statutory', 'medium', 'Overseas recruiting agent licence not provided',
        'Indian agents recruiting for overseas jobs must hold an MEA Recruiting Agent (RA) licence.',
        'Ask for the RA licence number and verify it on emigrate.gov.in.');
    } else if (input.agencyLicence) {
      add('Statutory', 'info', 'RA licence number provided', `Licence: ${input.agencyLicence}. Verify it on emigrate.gov.in (we cannot check it automatically).`);
    }
  }

  // ===== Pillar 2: Document forensics & provenance =====
  const meta = input.fileMeta || {};
  const producer = `${meta.producer || ''} ${meta.creator || ''}`.toLowerCase();
  if (/(canva|wps|ilovepdf|smallpdf|camscanner|pdfescape|sejda|word mobile|android|ios|photo|picsart)/.test(producer)) {
    add('Document Forensics', 'medium', 'Letter made with a consumer/mobile editor', `PDF producer: ${meta.producer || meta.creator}.`,
      'Corporate offer letters are normally generated by HR systems, not phone editors.');
  }
  if (meta.modDate && meta.creationDate && meta.modDate !== meta.creationDate) {
    add('Document Forensics', 'low', 'Document was modified after creation', `Created ${meta.creationDate}, modified ${meta.modDate}.`);
  }

  // Registry provenance: document IDs printed on the letter
  const docIds = [...new Set(text.toUpperCase().match(DOCID_RE) || [])];
  if (input.docId) docIds.push(String(input.docId).trim().toUpperCase());
  const registryHits = [];
  for (const id of [...new Set(docIds)]) {
    const o = get('SELECT o.*, c.name AS company_name, c.status AS company_status FROM offers o JOIN companies c ON c.id=o.company_id WHERE doc_id=?', id);
    if (!o) {
      add('Document Forensics', 'critical', `Registry ID ${id} does not exist`, 'The letter quotes a HireVerity Registry ID that was never issued.', 'This is a forged reference.');
      continue;
    }
    registryHits.push(o);
    if (o.status === 'revoked') add('Document Forensics', 'critical', `Registry letter ${id} was REVOKED`, `Reason: ${o.revoke_reason || 'not given'}.`);
    else if (o.status === 'superseded') add('Document Forensics', 'medium', `Registry letter ${id} was superseded`, `A newer version (${o.superseded_by}) replaced it.`);
    else good('Document Forensics', `Registry ID ${id} is active`, `Issued by ${o.company_name} for the role ${o.designation}.`);
    if (text.length > 100) {
      const cmp = compareWithRegistry(text, o);
      const bad = cmp.fields.filter((f) => f.status === 'mismatch');
      if (bad.length) {
        add('Document Forensics', 'critical', `Letter was altered: ${bad.map((f) => f.label).join(', ')} differ from the registry record`,
          `The text you submitted does not match what ${o.company_name} registered under ${id}${bad.some((f) => f.field === 'designation') ? ` (registered designation: “${o.designation}”)` : ''}.`,
          'Someone edited a genuine letter. Ask the employer to confirm the real terms through official channels.');
      } else if (cmp.fields.some((f) => f.status === 'match')) {
        good('Document Forensics', 'Letter content matches the registry record', cmp.fields.filter((f) => f.status === 'match').map((f) => f.label).join(', ') + ' match.');
      }
    }
    if (input.candidateName && U.normCompany(input.candidateName) !== U.normCompany(o.candidate_name)) {
      add('Duplicate / Reuse', 'critical', 'Registered letter belongs to someone else',
        `Registry ID ${id} was issued to ${U.maskName(o.candidate_name)}, not to the name you entered.`,
        'A genuine letter is being reused with your name — this is forgery.');
    }
  }

  // ===== Duplicate / reused offer detection =====
  const stripNames = [input.candidateName];
  const fp = U.fingerprint(text, stripNames);
  const dup = { exactFile: [], similarChecks: [], registryNear: [], scamTemplates: [] };

  if (input.fileHash) {
    const regFile = get('SELECT o.*, c.name AS company_name FROM offers o JOIN companies c ON c.id=o.company_id WHERE file_hash=?', input.fileHash);
    if (regFile) {
      if (input.candidateName && U.normCompany(input.candidateName) !== U.normCompany(regFile.candidate_name)) {
        add('Duplicate / Reuse', 'critical', 'This exact file is a registered letter issued to another person',
          `File SHA-256 matches registry letter ${regFile.doc_id} (${regFile.company_name}) issued to ${U.maskName(regFile.candidate_name)}.`);
      } else {
        good('Document Forensics', 'File is byte-identical to a registered letter',
          `SHA-256 matches ${regFile.doc_id} issued by ${regFile.company_name} (status: ${regFile.status}).`);
        if (regFile.status === 'revoked') add('Document Forensics', 'critical', 'But that registered letter is revoked', regFile.revoke_reason || '');
      }
    }
    const prior = all('SELECT public_id, candidate_name, candidate_email, created_at, company_name FROM checks WHERE file_hash=?', input.fileHash);
    const others = prior.filter((p) => (U.normEmail(p.candidate_email) || p.candidate_name) !== (U.normEmail(input.candidateEmail) || input.candidateName));
    dup.exactFile = others;
    if (others.length) {
      add('Duplicate / Reuse', others.length >= 2 ? 'critical' : 'high', `Same file already submitted by ${others.length} other ${others.length === 1 ? 'person' : 'people'}`,
        `An identical document (same SHA-256) was checked before by different candidates — first seen ${others[0].created_at}.`,
        'A single offer letter sent to many people is a mass-mailed scam pattern.');
    }
  }

  if (fp) {
    // known scam templates from verified blacklist reports
    for (const r of all("SELECT * FROM blacklist_reports WHERE status='verified' AND fingerprint IS NOT NULL")) {
      const sim = U.similarity(fp, U.parseFp(r.fingerprint));
      if (sim >= 0.45) dup.scamTemplates.push({ id: r.public_id, sim, company: r.entity_company });
    }
    if (dup.scamTemplates.length) {
      const best = dup.scamTemplates.sort((a, b) => b.sim - a.sim)[0];
      add('Duplicate / Reuse', 'critical', `Matches a known scam letter template (${Math.round(best.sim * 100)}% similar)`,
        `Text closely matches blacklist case ${best.id}${best.company ? ` (“${best.company}”)` : ''}, verified with evidence.`,
        'This template has been used to defraud other candidates.');
    }
    // near-duplicate of a genuine registry letter but no exact hash/ID match -> possible tampering
    for (const o of all("SELECT o.doc_id, o.fingerprint, o.candidate_name, o.status, c.name AS company_name FROM offers o JOIN companies c ON c.id=o.company_id WHERE o.fingerprint IS NOT NULL")) {
      const sim = U.similarity(fp, U.parseFp(o.fingerprint));
      if (sim >= 0.6 && !registryHits.some((h) => h.doc_id === o.doc_id)) dup.registryNear.push({ ...o, sim });
    }
    if (dup.registryNear.length && !registryHits.length) {
      const b = dup.registryNear.sort((a, z) => z.sim - a.sim)[0];
      add('Duplicate / Reuse', 'high', 'Looks like a copy of a registered letter, but it does not carry its Registry ID',
        `${Math.round(b.sim * 100)}% similar to a ${b.company_name} letter issued to ${U.maskName(b.candidate_name)}.`,
        `Ask ${b.company_name} HR for your own Registry ID, then verify it on the Registry page.`);
    }
    // mass-mailed template: near-identical text from other candidates
    const recent = all('SELECT public_id, candidate_name, candidate_email, fingerprint, created_at FROM checks WHERE fingerprint IS NOT NULL ORDER BY id DESC LIMIT 2000');
    for (const c of recent) {
      if ((U.normEmail(c.candidate_email) || c.candidate_name) === (U.normEmail(input.candidateEmail) || input.candidateName)) continue;
      const sim = U.similarity(fp, U.parseFp(c.fingerprint));
      if (sim >= 0.8) dup.similarChecks.push({ id: c.public_id, sim, at: c.created_at });
    }
    if (dup.similarChecks.length >= 1 && !dup.exactFile.length) {
      add('Duplicate / Reuse', dup.similarChecks.length >= 3 ? 'high' : 'medium',
        `Near-identical letter received by ${dup.similarChecks.length} other candidate(s)`,
        'Only names/numbers differ. Genuine offers are individual; identical letters to many people suggest a template scam.',
        registryHits.length ? 'The letter is registered, so this may simply be a standard company template.' : 'Verify with the employer directly.');
    }
  }

  // ===== Evidence-backed blacklist =====
  const ident = { company, domain: emailDomain && !FREE_MAIL.has(emailDomain) ? emailDomain : site, email, phone: input.recruiterPhone, upi: upis };
  const bl = blacklistMatches(ident);
  if (bl.length) {
    const why = [...new Set(bl.flatMap((h) => h.why))];
    const lost = bl.reduce((s, h) => s + (h.report.amount_lost || 0), 0);
    add('Blacklist', 'critical', `On the fraud blacklist — ${bl.length} verified report(s) (matched ${why.join(', ')})`,
      `Cases ${bl.map((h) => h.report.public_id).join(', ')}: ${[...new Set(bl.map((h) => h.report.scam_type))].join('; ')}. Victims reported ₹${lost.toLocaleString('en-IN')} lost. Each case is backed by evidence reviewed by moderators.`,
      'Stop all contact and do not pay. Add your own report to strengthen the case.');
  }
  const pend = blacklistMatches(ident, ['pending']);
  if (pend.length && !bl.length) {
    add('Blacklist', 'medium', `${pend.length} unverified report(s) mention these details`, 'Reports are awaiting evidence review by our moderators.');
  }

  // ===== Fraud ring intelligence (Neo4j graph) =====
  try {
    const ring = await require('./rings').lookup({ phones: [input.recruiterPhone], upis, emails: [email], domains: [emailDomain, site] });
    if (ring) {
      add('Blacklist', 'critical', `Linked to Fraud Ring #${ring.number}`,
        `Matched ${ring.matched.join(', ')}. This ring connects ${ring.reports} verified victim report(s)${ring.sightings ? ` and ${ring.sightings} other suspicious offer check(s)` : ''}, ₹${ring.amount_lost.toLocaleString('en-IN')} reported lost${ring.brands.length ? `, impersonating ${ring.brands.slice(0, 4).join(', ')}` : ''}.`,
        'This is an organised operation, not a one-off. Do not engage. See the ring on the Fraud Ring Radar.');
    }
  } catch { /* ring graph unavailable: skip */ }

  // ===== Scoring =====
  const seen = new Set();
  for (let i = signals.length - 1; i >= 0; i--) {
    const k = signals[i].title + signals[i].detail;
    if (seen.has(k)) signals.splice(i, 1); else seen.add(k);
  }
  let score = 0;
  let positives = 0;
  for (const s of signals) {
    if (s.severity === 'positive') positives++;
    else score += SEV_WEIGHT[s.severity] || 0;
  }
  score = Math.max(0, Math.min(100, score - positives * 6));
  const hasCritical = signals.some((s) => s.severity === 'critical');
  let verdict;
  if (evidencePoints < 3 && !hasCritical) verdict = 'insufficient';
  else if (hasCritical || score >= 55) verdict = 'high';
  else if (score >= 20) verdict = 'review';
  else verdict = 'lower';
  if (hasCritical) score = Math.max(score, 75);

  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, positive: 5 };
  signals.sort((a, b) => order[a.severity] - order[b.severity]);
  return { verdict, score, signals, fingerprint: fp, live, duplicates: dup, evidencePoints };
}

module.exports = { analyze, blacklistMatches, FREE_MAIL, BRANDS, FEE_WORDS, URGENCY_WORDS, TOO_GOOD, UPI_RE };
