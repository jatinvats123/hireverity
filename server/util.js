// Shared helpers: hashing, IDs, passwords, text fingerprinting, normalization
const crypto = require('crypto');

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// Unpredictable, human-friendly IDs (no 0/O/1/I confusion)
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function randomCode(groups = 3, size = 4) {
  const out = [];
  for (let g = 0; g < groups; g++) {
    let s = '';
    const bytes = crypto.randomBytes(size);
    for (let i = 0; i < size; i++) s += ALPHA[bytes[i] % ALPHA.length];
    out.push(s);
  }
  return out.join('-');
}
const token = (n = 24) => crypto.randomBytes(n).toString('base64url');

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pw, stored) {
  const [salt, hash] = String(stored).split(':');
  if (!salt || !hash) return false;
  const test = crypto.scryptSync(pw, salt, 64);
  return crypto.timingSafeEqual(test, Buffer.from(hash, 'hex'));
}

// ---------- Normalization ----------
const normEmail = (e) => String(e || '').trim().toLowerCase();
const normPhone = (p) => {
  const d = String(p || '').replace(/\D/g, '');
  return d.length >= 10 ? d.slice(-10) : d;
};
const normUpi = (u) => String(u || '').trim().toLowerCase();
const normCompany = (c) => String(c || '').toLowerCase()
  .replace(/\b(pvt|private|ltd|limited|llp|inc|corp|corporation|co|company|technologies|technology|tech|solutions|services|india|global|international)\b/g, '')
  .replace(/[^a-z0-9]/g, '');
function domainOf(input) {
  let s = String(input || '').trim().toLowerCase();
  if (!s) return '';
  if (s.includes('@')) s = s.split('@').pop();
  s = s.replace(/^[a-z]+:\/\//, '').split('/')[0].split('?')[0].split(':')[0];
  return s.replace(/^www\./, '');
}
// registrable-ish root (good enough for co.in / com etc.)
function rootDomain(d) {
  const parts = domainOf(d).split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const sld2 = ['co.in', 'co.uk', 'com.au', 'org.in', 'net.in', 'gov.in', 'ac.in', 'com.sg', 'co.ae'];
  const last2 = parts.slice(-2).join('.');
  return sld2.includes(last2) ? parts.slice(-3).join('.') : last2;
}

// ---------- Text fingerprinting (duplicate / reused offer detection) ----------
// Normalizes a letter so that personal details (names, numbers, dates) do not
// prevent matching, then builds a set of 5-word shingles. Similarity = Jaccard.
function normalizeLetter(text, stripNames = []) {
  let t = String(text || '').toLowerCase();
  for (const n of stripNames.filter(Boolean)) {
    for (const part of String(n).toLowerCase().split(/\s+/).filter((p) => p.length > 2)) {
      t = t.split(part).join(' ');
    }
  }
  return t
    .replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, ' email ')
    .replace(/\d[\d,./-]*/g, ' # ')
    .replace(/[^a-z#\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}
function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}
function fingerprint(text, stripNames = []) {
  const words = normalizeLetter(text, stripNames).split(' ').filter(Boolean);
  if (words.length < 12) return null;
  const set = new Set();
  for (let i = 0; i + 5 <= words.length; i++) set.add(fnv1a(words.slice(i, i + 5).join(' ')));
  // keep a bottom-k sketch so storage stays small for long letters
  return [...set].sort((a, b) => a - b).slice(0, 512);
}
function similarity(fpA, fpB) {
  if (!fpA || !fpB || !fpA.length || !fpB.length) return 0;
  const a = new Set(fpA);
  let inter = 0;
  for (const x of fpB) if (a.has(x)) inter++;
  return inter / (a.size + fpB.length - inter);
}
const parseFp = (s) => { try { return s ? JSON.parse(s) : null; } catch { return null; } };

function maskName(name) {
  return String(name || '').split(/\s+/).filter(Boolean)
    .map((p) => p[0].toUpperCase() + '*'.repeat(Math.max(2, p.length - 1))).join(' ');
}
function maskEmail(e) {
  const [u, d] = String(e || '').split('@');
  if (!d) return '';
  return `${u.slice(0, 2)}${'*'.repeat(Math.max(2, u.length - 2))}@${d}`;
}
function salaryBand(ctc) {
  if (!ctc) return 'Not disclosed';
  const bands = [[0, 300000], [300000, 600000], [600000, 1000000], [1000000, 1500000], [1500000, 2500000], [2500000, 4000000], [4000000, 7500000]];
  for (const [lo, hi] of bands) if (ctc >= lo && ctc < hi) return `${lo / 100000}–${hi / 100000} LPA`;
  return '75+ LPA';
}

// canonical JSON (sorted keys) so the content hash is reproducible
function canonical(obj) {
  if (Array.isArray(obj)) return `[${obj.map(canonical).join(',')}]`;
  if (obj && typeof obj === 'object') {
    return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(',')}}`;
  }
  return JSON.stringify(obj ?? null);
}

module.exports = {
  sha256, randomCode, token, hashPassword, verifyPassword,
  normEmail, normPhone, normUpi, normCompany, domainOf, rootDomain,
  normalizeLetter, fingerprint, similarity, parseFp, maskName, maskEmail, salaryBand, canonical,
};
