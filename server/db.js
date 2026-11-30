// HireVerity database layer (built-in node:sqlite, zero native deps)
const path = require('path');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
fs.mkdirSync(path.join(DATA_DIR, 'uploads'), { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, 'hireverity.db'));
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  role TEXT NOT NULL CHECK (role IN ('candidate','employer','admin')),
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  password_hash TEXT NOT NULL,
  location TEXT,
  headline TEXT,
  skills TEXT,
  experience_years REAL,
  notice_period TEXT,
  resume_text TEXT,
  salary_expectation INTEGER,
  salary_visibility TEXT DEFAULT 'hidden',  -- hidden | band | exact (candidate controlled)
  job_alerts INTEGER DEFAULT 0,
  dpdp_consent_at TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS google_auth_attempts (
  state_hash TEXT PRIMARY KEY,
  browser_hash TEXT NOT NULL,
  intent TEXT NOT NULL CHECK (intent IN ('login','signup','link')),
  next_path TEXT NOT NULL,
  job_alerts INTEGER NOT NULL DEFAULT 0,
  user_id INTEGER,
  session_hash TEXT,
  nonce TEXT NOT NULL,
  verifier TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS companies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_user_id INTEGER REFERENCES users(id),
  name TEXT NOT NULL,
  website TEXT,
  email_domain TEXT,
  reg_type TEXT,
  reg_id TEXT,
  description TEXT,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending','verified','rejected')),
  admin_note TEXT,
  verified_at TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  company_id INTEGER NOT NULL REFERENCES companies(id),
  title TEXT NOT NULL,
  location TEXT,
  work_mode TEXT,         -- onsite | hybrid | remote
  job_type TEXT,          -- full-time | internship | contract | part-time
  salary_min INTEGER,
  salary_max INTEGER,
  experience_min REAL DEFAULT 0,
  notice_period TEXT,     -- any | immediate | 15 | 30 | 60
  skills TEXT,
  description TEXT,
  knockout TEXT DEFAULT '[]',
  status TEXT DEFAULT 'open' CHECK (status IN ('open','closed')),
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES jobs(id),
  candidate_id INTEGER NOT NULL REFERENCES users(id),
  status TEXT DEFAULT 'applied',  -- applied | screening | interview | offer | hired | rejected | withdrawn
  answers TEXT DEFAULT '[]',
  knockout_passed INTEGER DEFAULT 1,
  notes TEXT DEFAULT '',
  consent_at TEXT,
  created_at TEXT DEFAULT (datetime('now')),
  updated_at TEXT DEFAULT (datetime('now')),
  UNIQUE (job_id, candidate_id)
);
CREATE TABLE IF NOT EXISTS saved_jobs (
  user_id INTEGER NOT NULL REFERENCES users(id),
  job_id INTEGER NOT NULL REFERENCES jobs(id),
  PRIMARY KEY (user_id, job_id)
);

-- Offer-letter trust registry
CREATE TABLE IF NOT EXISTS offers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  doc_id TEXT NOT NULL UNIQUE,
  company_id INTEGER NOT NULL REFERENCES companies(id),
  issued_by INTEGER REFERENCES users(id),
  candidate_name TEXT NOT NULL,
  candidate_email TEXT NOT NULL,
  designation TEXT NOT NULL,
  department TEXT,
  location TEXT,
  joining_date TEXT,
  ctc INTEGER,
  currency TEXT DEFAULT 'INR',
  offer_expiry TEXT,
  terms TEXT,
  issue_date TEXT NOT NULL,
  version INTEGER DEFAULT 1,
  parent_doc_id TEXT,
  superseded_by TEXT,
  content_hash TEXT NOT NULL,
  file_hash TEXT,
  fingerprint TEXT,
  status TEXT DEFAULT 'active' CHECK (status IN ('active','superseded','revoked')),
  revoke_reason TEXT,
  candidate_response TEXT DEFAULT 'pending' CHECK (candidate_response IN ('pending','accepted','declined')),
  responded_at TEXT,
  benchmark_optin INTEGER DEFAULT 0,
  verify_count INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS offer_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  offer_id INTEGER NOT NULL REFERENCES offers(id),
  type TEXT NOT NULL,
  detail TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
-- Candidate-controlled salary sharing
CREATE TABLE IF NOT EXISTS salary_shares (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  offer_id INTEGER NOT NULL REFERENCES offers(id),
  token TEXT NOT NULL UNIQUE,
  mode TEXT NOT NULL CHECK (mode IN ('exact','band','confirm')),
  recipient TEXT NOT NULL,
  purpose TEXT,
  expires_at TEXT NOT NULL,
  max_views INTEGER DEFAULT 0,
  revoked INTEGER DEFAULT 0,
  access_count INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS share_access (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id INTEGER NOT NULL REFERENCES salary_shares(id),
  ip TEXT,
  user_agent TEXT,
  accessed_at TEXT DEFAULT (datetime('now'))
);

-- Offer scam checker submissions
CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  user_id INTEGER,
  company_name TEXT,
  candidate_name TEXT,
  candidate_email TEXT,
  input TEXT,
  file_hash TEXT,
  file_name TEXT,
  fingerprint TEXT,
  verdict TEXT,
  score INTEGER,
  signals TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);

-- Evidence-backed fraud blacklist
CREATE TABLE IF NOT EXISTS blacklist_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  reporter_user_id INTEGER,
  reporter_name TEXT NOT NULL,
  reporter_email TEXT NOT NULL,
  entity_company TEXT,
  entity_domain TEXT,
  entity_email TEXT,
  entity_phone TEXT,
  entity_upi TEXT,
  entity_person TEXT,
  scam_type TEXT,
  amount_lost INTEGER DEFAULT 0,
  description TEXT NOT NULL,
  offer_text TEXT,
  fingerprint TEXT,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending','verified','rejected','disputed','removed')),
  admin_note TEXT,
  verified_at TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL REFERENCES blacklist_reports(id),
  kind TEXT,  -- screenshot | offer_letter | payment_proof | chat | other
  filename TEXT,
  mime TEXT,
  size INTEGER,
  sha256 TEXT NOT NULL,
  stored_path TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS disputes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL REFERENCES blacklist_reports(id),
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  statement TEXT NOT NULL,
  status TEXT DEFAULT 'open' CHECK (status IN ('open','upheld','rejected')),
  admin_note TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS grievances (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT,
  description TEXT NOT NULL,
  status TEXT DEFAULT 'open',
  created_at TEXT DEFAULT (datetime('now'))
);
-- One-time codes for email verification, password reset and reporter verification
CREATE TABLE IF NOT EXISTS otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  purpose TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER DEFAULT 0,
  used INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now'))
);
-- Public, append-only record of moderation decisions (transparency)
CREATE TABLE IF NOT EXISTS moderation_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_type TEXT NOT NULL,   -- blacklist_report | dispute | employer
  subject_ref TEXT NOT NULL,    -- public id / company name
  action TEXT NOT NULL,         -- verified | rejected | removed | upheld | dispute_rejected | ...
  from_status TEXT,
  to_status TEXT,
  public_note TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_otps_email ON otps(email, purpose);
CREATE INDEX IF NOT EXISTS idx_checks_file ON checks(file_hash);
CREATE INDEX IF NOT EXISTS idx_offers_file ON offers(file_hash);
CREATE INDEX IF NOT EXISTS idx_offers_email ON offers(candidate_email);
`);

// Lightweight migrations for databases created by earlier versions
function addColumn(table, column, def) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${def}`);
}
addColumn('users', 'email_verified', 'INTEGER DEFAULT 0');
addColumn('users', 'google_sub', 'TEXT');
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub ON users(google_sub) WHERE google_sub IS NOT NULL');
addColumn('blacklist_reports', 'reporter_verified', 'INTEGER DEFAULT 0');

// Small helpers so route code stays readable
const all = (sql, ...p) => db.prepare(sql).all(...p);
const get = (sql, ...p) => db.prepare(sql).get(...p);
const run = (sql, ...p) => db.prepare(sql).run(...p);

module.exports = { db, all, get, run, DATA_DIR };
