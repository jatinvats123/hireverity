// Field-level tamper detection: compares the text of a submitted letter with the
// registry record it claims to be. Catches edits such as a changed CTC, designation,
// joining date or name even when the file was never sealed.
const U = require('./util');

const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
const norm = (s) => String(s || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').replace(/\s+/g, ' ').trim();

function dateVariants(iso) {
  const m = String(iso || '').match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return [];
  const [, y, mo, d] = m; const di = String(+d); const mi = +mo - 1; const mon = MONTHS[mi];
  return [`${y}-${mo}-${d}`, `${d}/${mo}/${y}`, `${di}/${+mo}/${y}`, `${d}-${mo}-${y}`, `${d}.${mo}.${y}`, `${mo}/${d}/${y}`,
    `${di} ${mon} ${y}`, `${d} ${mon} ${y}`, `${mon} ${di} ${y}`, `${di} ${mon.slice(0, 3)} ${y}`, `${d} ${mon.slice(0, 3)} ${y}`, `${mon.slice(0, 3)} ${di} ${y}`]
    .map(norm);
}

// money amounts written in the letter, as annual rupee values
function amounts(text) {
  const out = [];
  const t = String(text).toLowerCase().replace(/(\d),(?=\d)/g, '$1');
  for (const m of t.matchAll(/(₹|rs\.?|inr)?\s*(\d+(?:\.\d+)?)\s*(lpa|lakhs?|lacs?|crores?|cr)?/g)) {
    const [, currency, num, unit] = m;
    // only count numbers that look like money: currency sign, unit, or a pay keyword just before
    const before = t.slice(Math.max(0, m.index - 40), m.index);
    if (!currency && !unit && !/(ctc|salary|compensation|annum|remuneration|package|pay)/.test(before)) continue;
    let v = parseFloat(num);
    if (/lpa|lakh|lac/.test(unit || '')) v *= 100000;
    else if (/cr/.test(unit || '')) v *= 10000000;
    if (v >= 50000) out.push(Math.round(v));
  }
  return out;
}

// offer: registry row with company_name. Returns { checked, tampered, fields: [...] }
function compareWithRegistry(text, offer) {
  const body = ` ${norm(text)} `;
  const has = (v) => !!norm(v) && body.includes(` ${norm(v)} `);
  const fields = [];
  const push = (field, label, status, expected) => fields.push({ field, label, status, expected });

  push('candidate', 'Candidate name', has(offer.candidate_name) ? 'match' : 'mismatch', U.maskName(offer.candidate_name));
  push('company', 'Employer name', has(offer.company_name) || has(String(offer.company_name).split(/\s+/)[0]) ? 'match' : 'mismatch', offer.company_name);
  push('designation', 'Designation', has(offer.designation) ? 'match' : 'mismatch', offer.designation);
  if (offer.location) push('location', 'Location', has(offer.location) ? 'match' : 'not_found', offer.location);
  if (offer.joining_date) {
    const ok = dateVariants(offer.joining_date).some((d) => body.includes(` ${d} `));
    push('joining_date', 'Joining date', ok ? 'match' : 'not_found', offer.joining_date);
  }
  if (offer.ctc) {
    const found = amounts(text);
    let status = 'not_found';
    if (found.length) status = found.some((a) => Math.abs(a - offer.ctc) <= 1000) ? 'match' : 'mismatch';
    push('ctc', 'Compensation (CTC)', status, 'private'); // never disclose the real figure
  }
  const tampered = fields.some((f) => f.status === 'mismatch');
  return { checked: true, tampered, fields };
}

module.exports = { compareWithRegistry };
