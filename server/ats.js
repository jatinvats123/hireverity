// Free ATS resume checker: deterministic, explainable heuristics (no AI needed)
const STOP = new Set('a an the and or for to of in on at with by from as is are be will you your we our this that it its have has who what job role work team using use including across able strong good plus etc years year experience need needs looking must should would want candidate candidates ideal required preferred knowledge working day role responsibilities requirements'.split(' '));
const VERBS = ['led', 'built', 'designed', 'developed', 'implemented', 'improved', 'reduced', 'increased', 'launched', 'managed', 'created', 'automated',
  'optimized', 'delivered', 'migrated', 'owned', 'scaled', 'mentored', 'analyzed', 'drove', 'shipped', 'architected', 'resolved', 'negotiated', 'achieved'];
const SECTIONS = { experience: /(experience|employment|work history|internship)/i, education: /(education|qualification|academic)/i,
  skills: /(skills|technical skills|technologies|tools)/i, projects: /(projects|portfolio)/i, summary: /(summary|profile|objective|about me)/i,
  certifications: /(certifications?|licenses|courses)/i };

function keywords(text, n = 30) {
  const freq = {};
  for (const w of String(text).toLowerCase().match(/[a-z][a-z+#.]{1,30}/g) || []) {
    const t = w.replace(/\.$/, '');
    if (STOP.has(t) || t.length < 2) continue;
    freq[t] = (freq[t] || 0) + 1;
  }
  return Object.entries(freq).sort((a, b) => b[1] - a[1]).slice(0, n).map(([w]) => w);
}

function atsScore(resume, jd) {
  const lower = resume.toLowerCase();
  const words = resume.split(/\s+/).filter(Boolean);
  const lines = resume.split(/\n/).map((l) => l.trim()).filter(Boolean);
  const fixes = [];

  // 1. structure
  const found = Object.entries(SECTIONS).filter(([, re]) => re.test(resume)).map(([k]) => k);
  const structure = Math.round((Math.min(found.length, 5) / 5) * 100);
  for (const s of ['experience', 'education', 'skills']) if (!found.includes(s)) fixes.push(`Add a clearly titled “${s[0].toUpperCase() + s.slice(1)}” section — ATS parsers look for standard headings.`);

  // 2. contact
  const hasEmail = /[\w.+-]+@[\w-]+\.[\w.]+/.test(resume);
  const hasPhone = /(\+?\d[\d\s-]{8,}\d)/.test(resume);
  const hasLink = /(linkedin\.com|github\.com|portfolio|https?:\/\/)/i.test(resume);
  const contact = Math.round(((hasEmail + hasPhone + hasLink) / 3) * 100);
  if (!hasEmail) fixes.push('Add a professional email address at the top.');
  if (!hasPhone) fixes.push('Add a phone number with country code.');
  if (!hasLink) fixes.push('Add your LinkedIn / GitHub / portfolio link.');

  // 3. impact
  const bullets = lines.filter((l) => /^[-•*▪●]/.test(l) || VERBS.some((v) => l.toLowerCase().startsWith(v)));
  const metrics = lines.filter((l) => /(\d+%|\d+x|₹|\$|\d{2,}[,\d]*\s*(users|customers|clients|hours|days|crore|lakh|k\b|m\b))/i.test(l)).length;
  const verbHits = VERBS.filter((v) => new RegExp(`\\b${v}\\b`, 'i').test(resume)).length;
  const impact = Math.min(100, Math.round(metrics * 12 + verbHits * 5 + Math.min(bullets.length, 10) * 3));
  if (metrics < 3) fixes.push(`Only ${metrics} line(s) contain numbers. Quantify impact (e.g. “reduced load time by 40%”).`);
  if (verbHits < 5) fixes.push('Start bullets with strong action verbs (Built, Led, Reduced, Automated…).');

  // 4. length & readability
  const wc = words.length;
  let length = 100;
  if (wc < 250) { length = 45; fixes.push(`Resume is short (${wc} words). Aim for 400–800 words.`); }
  else if (wc > 1100) { length = 60; fixes.push(`Resume is long (${wc} words). Trim to 1–2 pages.`); }
  const longLines = lines.filter((l) => l.split(' ').length > 45).length;
  if (longLines) { length -= 15; fixes.push(`${longLines} paragraph(s) are very long. Break them into bullets.`); }
  if (/[│┃║╔╗╚╝|]{3,}|\t{2,}/.test(resume)) { length -= 20; fixes.push('Tables / multi-column layouts detected — use a single-column layout so ATS can parse it.'); }
  if (/(photo|date of birth|marital status|religion)/i.test(resume)) fixes.push('Remove personal details like photo, DOB, marital status — not needed and can introduce bias.');

  // 5. keyword match vs JD
  let match = null; let missing = []; let matched = [];
  if (jd && jd.length > 50) {
    const kws = keywords(jd, 35);
    matched = kws.filter((k) => lower.includes(k));
    missing = kws.filter((k) => !lower.includes(k)).slice(0, 15);
    match = Math.round((matched.length / Math.max(1, kws.length)) * 100);
    if (match < 60) fixes.push(`Only ${match}% of key job-description terms appear. Consider adding (truthfully): ${missing.slice(0, 8).join(', ')}.`);
  }

  const parts = { structure, contact, impact, length: Math.max(0, length) };
  if (match !== null) parts.keywords = match;
  const vals = Object.values(parts);
  const score = Math.round(vals.reduce((a, b) => a + b, 0) / vals.length);
  return { score, parts, sections_found: found, word_count: wc, metrics_lines: metrics, matched_keywords: matched, missing_keywords: missing, fixes: fixes.slice(0, 10) };
}

module.exports = { atsScore };
