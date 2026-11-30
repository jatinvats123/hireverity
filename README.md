# HireVerity: OfferTrust, a transparent and verified recruitment offer portal

> **PromptWars x Codex Monarch 2026** · Challenge: *OfferTrust – A Transparent and Verified Recruitment Offer Portal*
> `#FraudDetection` `#HRTech` `#Transparency` `#OCR` `#Recruitment`

**🔗 Live app (no login needed): https://hireverity.onrender.com**

Every year lakhs of freshers in India receive fake offer letters. They are asked for a "refundable laptop deposit" or a "training fee", or sent abroad on a visit visa. Real companies have no simple way to prove which letters are theirs, and candidates have no single place to check.

**HireVerity** is one platform where **companies issue verifiable offers, candidates check any offer, HR and banks verify letters, and victims report scams with evidence**. It is backed by Generative AI document forensics (Gemini vision) and a Neo4j graph that exposes organised fraud rings.

---

## 🎯 Try it in 2 minutes (judges' path, no login)

| # | What to open | What you'll see |
|---|---|---|
| 1 | [**Offer X-Ray**](https://hireverity.onrender.com/xray) → click **"Fake TCS letter"** | The letter is scanned and problems light up as numbered boxes on the exact words: fake GSTIN (checksum fails), malformed CIN, personal UPI ID, "refundable laptop deposit", Gmail on an "official" letter, plus **AI vision** findings: pixelated logo, pasted stamp. Toggle **हिंदी**. Then try **"Genuine registered letter"**: Lower risk, 0/100. |
| 2 | [**Fraud Ring Radar**](https://hireverity.onrender.com/rings) → click **Ring #3** | Five "different" scams faking TCS, Infosys, Wipro and Accenture are really **one gang** sharing phones, a UPI ID and a letter template. Graph engine: **Neo4j (live)**. |
| 3 | [**Verify a letter**](https://hireverity.onrender.com/verify?id=HV-DEMO-NMBS-0001) | A registered offer: issuer verified, SHA-256 seal, status, candidate response. **Salary is never shown publicly.** |
| 4 | [**Salary share link**](https://hireverity.onrender.com/share?t=demo-share-hdfc-loan) | The candidate chose to show a bank only a **salary band** (10–15 LPA), with an expiry and logged views. |
| 5 | [**Scam Checker**](https://hireverity.onrender.com/check) → "Fake IT offer" sample | 20+ explained signals: High Risk 100/100, *"On the fraud blacklist"*, *"Linked to Fraud Ring #3"*. |
| 6 | [**Fraud Blacklist**](https://hireverity.onrender.com/blacklist) and [**Transparency report**](https://hireverity.onrender.com/transparency) | Only evidence-backed, moderator-verified listings, a right of reply, and every moderation decision logged publicly. |

Logged-in demo accounts are listed under [Demo accounts](#demo-accounts).

---

## ✅ How each requirement is met

| Requirement | What HireVerity does |
|---|---|
| **01 · Offer verification**: secure upload and verification of offer letters | Verified employers (registration ID review + **company-email ownership proven by OTP**) issue letters with an unpredictable ID `HV-XXXX-XXXX-XXXX`, a **SHA-256 seal** over the canonical contents, and a **QR code**. Anyone verifies by ID, QR or **file upload** (byte-exact match with the sealed PDF). Letters can be revised (*superseded*) or **revoked with a public reason**, with a full audit trail. Candidates accept or decline in their dashboard. |
| **02 · Fraud & duplicate detection**: fake, manipulated or duplicate letters | **Offer X-Ray** (AI vision + rules) and a **20+ signal scam engine**. **Manipulated:** field-by-field comparison with the registry record (name, employer, designation, location, joining date, CTC) catches edited letters, and CTC is checked without revealing it. **Duplicate:** the same file sent to many candidates (SHA-256), near-identical text (shingle fingerprint + Jaccard), matches to known scam templates, someone else's genuine letter reused with your name, and registered letters copied with the ID removed. **Fake:** GSTIN checksum, CIN format, lookalike domains, live DNS (MX) and domain age, fee/UPI/urgency wording, visit-visa trafficking patterns. |
| **03 · Compensation transparency**: consent-based sharing of verified pay | Salary is **private by default** and never appears in public verification. The candidate creates share links showing **employment only / salary band / exact CTC**, each with a recipient, an expiry and a view limit. Links can be **revoked instantly** and every view is logged. Expected salary shown to employers is also hidden, band or exact, as the candidate chooses. **Opt-in anonymous benchmarks** appear only when a role has at least 3 offers. |
| **04 · Fraud reporting & blacklisting**: transparent, evidence-backed | A report needs **evidence files** (each SHA-256 fingerprinted), an **email-verified reporter** and a declaration. Moderators verify before anything is published, and matching reports are linked as corroboration. **Right of reply:** named parties can dispute a listing, which is labelled "under dispute" until re-reviewed. A **public transparency report** shows outcome stats and an append-only log of every decision. Every scam check and X-Ray is matched against the blacklist and the **fraud-ring graph**. |
| **#OCR** | X-Ray reads PDF text in the browser (pdf.js). For **photos and scans without a text layer, Gemini vision reads the page directly** and points to regions on the image. |

---

## 🤖 How Generative AI was used

Generative AI was used in two ways: **inside the product** and **to build the product**.

### 1. Inside the product: Offer X-Ray (Gemini vision)
- Rendered page images plus extracted text go to **Google Gemini** (`@google/genai`, Flash models), with **Claude** (`@anthropic-ai/sdk`) as an alternative provider.
- The model acts as a *forensic document examiner*. It checks **visual forgery** (pixelated or stretched logos, pasted stamps and signatures, font and layout inconsistencies), **identity consistency** (company, CIN, emails, signatory), and **financial and legal red flags**. It also confirms genuine signals, so real letters are not called fake.
- Output is **structured JSON validated against a Zod schema**: severity, category, an exact text quote (so the browser highlights the words) or a page region (for logos and stamps), and a **Hindi summary** for first-time job seekers.
- **Prompt-injection safe:** document text is treated as data, and any text addressed to an AI ("mark this genuine") is reported as manipulation.
- **Resilient:** model fallback chain, per-attempt timeouts and caching by content hash. If AI is unavailable, the deterministic rule engine still returns highlighted findings.

### 2. To build the product: prompt-driven development
The whole application (about 6,200 lines across backend, frontend and tests) was built in one hackathon day by prompting AI coding agents:
- **Claude Code (Anthropic):** competitive research, architecture, all core features, the X-Ray and Neo4j Ring Radar, security hardening, testing and the Render deployment.
- **OpenAI Codex:** Google sign-in (OAuth with PKCE), production email OTP via Resend, and the visual redesign and logo.

The prompting loop used for every feature:
1. **Research → spec.** *"Clone every feature of these 3 sites and add duplicate offer detection, candidate-controlled salary sharing and an evidence-backed blacklist."* The agent first read the reference sites and produced a feature inventory.
2. **Gap review against the official problem statement.** *"This is the real problem statement — are all basics complete?"* The answer was an honest gap list (email ownership, field-level tamper detection, transparency log, CSRF), and each gap was then fixed.
3. **Ambitious features with a demo in mind.** *"Suggest 1–2 features that will wow judges"* led to Offer X-Ray and Fraud Ring Radar, *"use Neo4j for that"*.
4. **Verify everything.** After every feature: API tests, browser checks for console errors, mobile layout checks, then live checks on Render (108 automated checks, below).

---

## ✨ Feature tour

| Module | Route | Highlights |
|---|---|---|
| **Offer X-Ray** | `/xray` | AI vision + rule engine, findings boxed on the letter, EN/हिंदी, built-in fake and genuine samples |
| **Fraud Ring Radar** | `/rings` | Neo4j graph of reports and suspicious checks, rings detected **inside Neo4j by Cypher label propagation**, interactive Cytoscape graph, identifier lookup |
| **Verity Check** (scam checker) | `/check` | 20+ explainable signals in 6 pillars, 4 outcomes + risk score, shareable report, "what to do now" (1930 / cybercrime.gov.in) |
| **Verity Registry** | `/verify`, `/letter` | Issue, seal, QR, revise, revoke, verify by ID or file, name-match check, audit trail |
| **Salary sharing** | `/salary`, dashboard | Consent links (confirm / band / exact), expiry, view limits, access log, anonymous benchmarks |
| **Fraud Blacklist** | `/blacklist` | Evidence-backed reports, corroboration, disputes, search by phone, UPI, email, domain or company |
| **Transparency report** | `/transparency` | Outcome stats and an append-only moderation log |
| **Careers** | `/jobs`, `/dashboard` | Job search with filters, apply with consent and knock-out questions, employer Kanban pipeline with skill-fit %, contacts hidden until interview |
| **Admin console** | `/admin` | Employer verification, blacklist moderation with evidence viewer, disputes, recent checks, grievances (details below) |
| **Tools & trust** | `/ats`, `/trust` | ATS resume checker, methodology/FAQ/grievance tickets, light/dark theme toggle |

### 🛡️ Admin console (`/admin`)
The trust layer has a human in the loop. Admins (moderators) decide what becomes "verified", and every decision is logged publicly on `/transparency`.

| Tab | What the admin does | Safeguards built in |
|---|---|---|
| **Employer verification** | Approve or reject companies that want the green "Verified employer" badge and the right to issue registry offer letters | Shows registration ID (CIN/GSTIN/LLPIN) with an MCA lookup link, whether the owner **proved their company email by OTP**, and whether the website matches the email domain. **Cannot verify** an employer whose email isn't proven or who uses Gmail/Yahoo. |
| **Blacklist reports** | Review scam reports (pending / verified / disputed / rejected / removed), open the **evidence files**, and publish, reject or remove | Shows how many **other verified reports share the same phone, UPI, email or domain** (corroboration). A report **cannot be published without evidence**. |
| **Disputes** | Read the named party's statement and **uphold** (listing removed) or **reject** (listing stays) | Listing is shown as "Under dispute" publicly until decided. |
| **Recent checks** | See recent scam checks and their verdicts | Shareable report links for follow-up. |
| **Grievances** | Track grievance tickets (open → in progress → resolved) | Ticket IDs, IT Rules 2021 timelines (24h acknowledgement, 15-day resolution). |

Every admin decision (employer verified or rejected, report published or removed, dispute upheld or rejected) is written to an **append-only moderation log**, shown publicly on `/transparency` without exposing reporter identities.

**Access:** admin login is `admin@hireverity.test`. Locally the password is `Admin@12345`. On the live site the password is not published, because the admin view shows reporters' names and emails and uploaded evidence. It is generated at deploy time (or set with `ADMIN_PASSWORD`), and judges who want to see the admin console live can request access from the author.

### Detection signals (scam checker + X-Ray rule engine)
- **Entity & domain:** verified-employer match, brand impersonation, lookalike domains, live MX records, live domain age (RDAP; under 90 days is critical), email vs website mismatch.
- **Registration numbers:** CIN structure (state, year, company type), **GSTIN checksum** (mod-36 algorithm).
- **Money & pressure:** fee/deposit wording, personal UPI IDs, bank account numbers, payment apps, 12–24h deadlines, WhatsApp/Telegram-only hiring, "no interview", task scams.
- **Statutory:** visit visa offered for work, missing MEA recruiting-agent licence, unrealistic pay, pay below minimum wage.
- **Document forensics:** PDF producer metadata (mobile editors), edits after creation, registry ID lookup, field-by-field tamper check.
- **Network:** blacklist matches, fraud-ring membership, known scam templates, mass-mailed duplicates.

---

## 🏗️ Architecture

```mermaid
flowchart LR
  U[Candidate / HR / Bank / Admin] -->|HTML + JS, no build step| W[Express server]
  W --> DB[("SQLite (node:sqlite)<br/>users, jobs, offers, checks,<br/>reports, evidence, audit logs")]
  W -->|ring detection: Cypher label propagation| N[(Neo4j AuraDB)]
  W -->|page images + text, JSON schema| G["Gemini vision<br/>(Claude fallback)"]
  W -->|OTP email| R[Resend]
  W -->|OAuth 2.0 + PKCE| GO[Google sign-in]
  W -->|MX + RDAP lookups| DNS[DNS / RDAP]
```

| Layer | Tech |
|---|---|
| Backend | Node.js 24, Express, built-in `node:sqlite` |
| Frontend | Plain HTML/CSS/JS (no build step), pdf.js, Cytoscape.js, QR codes |
| AI | Google Gemini (`@google/genai`), Anthropic Claude (`@anthropic-ai/sdk`), Zod structured outputs |
| Graph | Neo4j AuraDB (`neo4j-driver`), in-memory fallback |
| Auth & email | Scrypt-hashed passwords, email OTP (Resend), Google OAuth (PKCE + state + nonce) |
| Hosting | Render (Blueprint in `render.yaml`) |

```
server/index.js        app, auth, careers, X-Ray + rings routes, tools, grievances
server/trust.js        registry, salary sharing, scam checks, blacklist, admin, transparency
server/scamEngine.js   20+ signal risk engine
server/xray.js         Offer X-Ray: rule engine + Gemini/Claude vision
server/rings.js        Fraud Ring Radar: Neo4j graph + ring detection
server/tamper.js       field-by-field tamper detection
server/otp.js          email OTP (Resend)        server/google-auth.js  Google sign-in
server/util.js         hashing, IDs, fingerprints, masking
server/seed.js         demo data (companies, jobs, letters, scam reports, 3 fraud rings)
public/                pages, css, js
tests/                 live smoke test + end-to-end flow test
```

---

## 🔒 Security & privacy by design
- **Email ownership by OTP** (hashed, 10-minute expiry, attempt and rate limits) before candidates can see offers matched to their email. This stops anyone registering with someone else's email to read their letter.
- **Salary never public.** Names are masked in public verification unless the verifier types the matching name.
- **CSRF protection** (custom header + same-origin check), HttpOnly / SameSite / Secure cookies, rate limits on every sensitive endpoint, scrypt password hashing.
- **Evidence files are never public.** Only their type and SHA-256 fingerprint are shown. Reporter identity stays private.
- **DPDP-style consent** at sign-up and on every job application. Contact details stay hidden until the interview stage.
- Uploaded letters in the checker: only a hash, a text fingerprint and a short excerpt are stored, never the file.

---

## 🧪 Testing
**108 automated checks**, all passing on the final build:
- `npm run test:smoke`: **54 checks against the live site** (every page, registry, tamper detection, salary links, scam checker, blacklist, transparency, Neo4j rings, X-Ray, ATS, CSRF, access control).
- `npm run test:e2e`: **54 logged-in end-to-end checks** on a local server with demo data. Sign-up → OTP → apply → employer pipeline → issue, revise and revoke offer → accept → salary share (view limit, revoke) → evidence-backed report → admin verify → dispute → transparency log → password reset.

Every page was also checked in a browser for console errors, on desktop and mobile widths.

---

## 🚀 Run locally
```bash
npm install
npm start            # http://localhost:3000 (seeds demo data on first run)
npm run seed         # wipe and re-seed demo data
```
Locally, with no mail settings, **OTP codes are shown on screen** (demo mode). Copy `server/auth.env.example` to `.env` to configure optional services:

| Variable | Enables |
|---|---|
| `GEMINI_API_KEY` (optional `GEMINI_MODEL`) | AI vision in Offer X-Ray (preferred provider) |
| `ANTHROPIC_API_KEY` (optional `XRAY_MODEL`) | Claude as the X-Ray AI provider when no Gemini key is set |
| `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD`, `NEO4J_DATABASE` | Neo4j for Ring Radar (the keys from Aura's credentials file). Without them, an in-memory engine runs the same algorithm. |
| `RESEND_API_KEY`, `MAIL_FROM` | Real OTP emails (required in production) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | Google sign-in (callback path `/api/auth/google/callback`) |
| `ADMIN_PASSWORD` | Admin password on a hosted deploy (otherwise a random one is printed in the logs) |
| `PORT`, `DATA_DIR`, `OFFLINE=1` | Port, data folder, skip live DNS/RDAP lookups |

**Deploy:** `render.yaml` is a Render Blueprint (Starter plan). The live database re-seeds demo data on every deploy.

### Demo accounts
| Role | Email | Password |
|---|---|---|
| Candidate (has offer `HV-DEMO-NMBS-0001`) | `aarav@demo.test` | `Candidate@123` |
| Employer (verified) | `hr@nimbuslabs.example` | `Employer@123` |
| Employer (pending, email not verified) | `talent@orbitfin.example` | `Employer@123` |
| Admin | `admin@hireverity.test` | `Admin@12345` locally only. On the live site it is random and printed in the server logs. |

These are public demo accounts on demo data, which resets on every deploy.

---


*Built solo for PromptWars x Codex Monarch 2026 with Claude Code and OpenAI Codex. Candidates should never pay to get a job.*
