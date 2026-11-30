# HireVerity

A trusted-hiring platform: a job board, an offer **scam checker**, and a tamper-evident **offer-letter registry**, plus three trust features: **duplicate/reused offer detection**, **candidate-controlled salary sharing**, and an **evidence-backed fraud blacklist**.

It's built with Node.js 22.13+ (uses the built-in `node:sqlite`) and Express. The frontend is plain HTML/CSS/JS with no build step.

## Run

```
npm install
npm start            # http://localhost:3000  (auto-seeds demo data on first run)
npm run seed         # wipe and re-seed demo data
```

Environment variables:
- `PORT` (default 3000), `DATA_DIR` (default `./data`), `OFFLINE=1` to skip the live DNS (MX) and RDAP (domain-age) lookups.
- `RESEND_API_KEY` and `MAIL_FROM` enable verification, reset, and report OTP emails.
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI` enable Google sign-in.
- `ADMIN_PASSWORD` — admin login on a hosted deploy (if unset on Render, a random one is printed in the logs).

### Google sign-in and email delivery

For local development, copy `server/auth.env.example` to `.env` and set the values before running `npm start`. For Render, set the same variables under the service's Environment settings.

- Create a **Web application** OAuth client in Google Cloud. Add the exact callback URL as an authorized redirect URI. Use `http://localhost:3000/api/auth/google/callback` locally and `https://YOUR-APP-HOST/api/auth/google/callback` on Render. If the OAuth app is in testing, add the Google accounts that will test sign-in. [Google setup](https://developers.google.com/identity/openid-connect/openid-connect)
- Set `RESEND_API_KEY` and `MAIL_FROM` to a sender on a domain you verified in Resend, such as `HireVerity <auth@your-domain.example>`. Register with a test email and confirm the code arrives. [Resend sender domains](https://resend.com/docs/dashboard/domains/introduction)
- Candidate Google signup records the signup consent. Existing candidates and employers sign in with their password, then connect a Google account with the same email in the dashboard. Employer signup still collects company details.
- Local development with both Resend settings empty shows OTPs on screen by default. Set `DEMO_OTP=0` locally to disable demo mode. Production and Render require real mail settings for OTP delivery.

### Demo accounts (local test data, see `server/seed.js`)

| Role | Email | Password |
|---|---|---|
| Admin | admin@hireverity.test | Admin@12345 locally; on Render it is the generated `ADMIN_PASSWORD` env var |
| Employer (verified) | hr@nimbuslabs.example | Employer@123 |
| Employer (pending, email not yet verified) | talent@orbitfin.example | Employer@123 |
| Candidate (has offer `HV-DEMO-NMBS-0001`) | aarav@demo.test | Candidate@123 |

## Features

### 1. Careers (`/jobs`, `/job`, `/dashboard`)
- Candidate and employer sign-up with DPDP consent. Employers give their CIN/GSTIN/LLPIN, and the email domain is captured for verification.
- Job search filters: keyword, location, work mode, job type, notice period, experience, minimum salary, verified-only, and sort.
- Apply with explicit consent and knock-out questions. Candidate contact details stay masked until the interview stage.
- Employer pipeline: Kanban board (applied → screening → interview → offer → hired / rejected), skill-fit %, private notes.
- Unverified employers can have at most 3 open jobs. An admin verifies companies.
- Free ATS resume checker (`/ats`): structure, contact details, impact/metrics, length, and keyword match against a job description. PDFs are read in the browser with pdf.js.

### 2. Verity Check: offer scam checker (`/check`)
More than 20 explainable signals across 6 pillars. The result is one of 4 outcomes (Lower / Review / High / Insufficient) plus a 0–100 score, and each report gets a shareable ID.
- **Entity & domain:** verified-employer match, brand impersonation and lookalike domains, live MX records, live domain age (RDAP, under 90 days is critical), email vs website domain mismatch.
- **Comms & money:** free or disposable webmail, fee/deposit wording, payment apps, personal UPI IDs, WhatsApp/Telegram-only hiring, urgency pressure, "no interview", task-scam wording.
- **Statutory:** visit visa offered for work, missing MEA RA licence for overseas jobs, pay that is unrealistic for the role, pay below minimum wage.
- **Document forensics:** PDF producer/creator metadata, edits after creation, Registry ID lookup (missing, revoked or superseded).
- Includes sample cases, a privacy notice, and a "what to do now" guide (1930 / cybercrime.gov.in).

### 3. Verity Registry: offer-letter verifier (`/verify`, `/letter`)
- Only verified employers can issue letters. Each letter gets an unpredictable ID (`HV-XXXX-XXXX-XXXX`), a SHA-256 seal over its canonical content, and a QR code.
- Letter status can be active, superseded (revisions are versioned) or revoked (with a public reason). Every change goes into an audit trail.
- An optional **sealed final PDF**: anyone can upload a copy, and the SHA-256 comparison shows whether it was tampered with.
- Public verification masks the candidate's name unless the verifier types the matching name, and it never shows salary.
- The candidate accepts or declines from their dashboard. A duplicate-issuance guard stops the same candidate getting two active letters by accident.

### 4. Duplicate / reused offer detection
- The **same file** (SHA-256) submitted by different candidates → mass-mailed scam.
- **Near-identical text** (5-word shingle fingerprint, Jaccard similarity, with names and numbers stripped) sent to many candidates.
- Text that matches a **known scam template** from verified blacklist cases.
- A **genuine registry letter reused** under someone else's name: the file hash or Registry ID belongs to a different candidate.
- A **copy of a registry letter without its ID**, which points to tampering.

### 5. Candidate-controlled salary sharing (`/salary`, dashboard → My offers)
- Salary is private by default. The candidate creates share links that show only one of: employment confirmation, a salary band, or the exact CTC.
- Each link has a recipient label, an expiry, an optional view limit, can be revoked at any time, and logs every access.
- Profile-level salary-expectation visibility (hidden / band / exact) for employers the candidate applies to.
- Opt-in anonymous salary benchmarks (a role is only shown once there are 3 or more samples).

### 6. Evidence-backed fraud blacklist (`/blacklist`)
- A report needs at least one evidence file (each one SHA-256 fingerprinted) plus a declaration. Reporter identity is never published.
- Moderators review it in `/admin`, and a report cannot be verified without evidence. Matching reports are linked as corroboration.
- Right of reply: anyone named can dispute a listing → it shows as "Under dispute" → an admin upholds (removes) or rejects the dispute.
- Every scam check is matched against verified entries (email, domain, phone, UPI, company). Pending reports produce a softer warning.

### Trust & admin
- `/trust`: methodology, limits, FAQ, and a grievance form that issues a ticket ID (24h acknowledgement / 15-day resolution).
- `/admin`: employer verification, report moderation with evidence viewer, disputes, recent checks, grievances.

### 7. Offer X-Ray (`/xray`) — AI document forensics
Upload a PDF or photo of an offer letter (or try the built-in fake / genuine samples). The letter is drawn on the page and every problem gets a numbered box on the exact words, with explanations in **English or Hindi**.
- **Rule engine (always on):** CIN format checks, GSTIN **checksum** validation, personal UPI IDs, fee or deposit wording, bank accounts, pressure tactics, WhatsApp-only contact, generic "Dear Candidate" greetings, free-mail addresses on an official letter, lookalike domains, letters naming two different employers, registry ID + field-by-field tamper check, the fraud blacklist, fraud-ring links, and known scam templates.
- **Claude vision (when `ANTHROPIC_API_KEY` is set):** `claude-opus-5-5` inspects the rendered pages for visual forgery (low-resolution or stretched logos, pasted stamps and signatures, font and layout inconsistencies) and returns structured findings with page regions. Text inside the document is treated as data; prompt-injection attempts are reported as manipulation. Results are cached by content hash.

### 8. Fraud Ring Radar (`/rings`) — Neo4j graph intelligence
Verified scam reports and high-risk offer checks become graph nodes. Phone numbers, UPI IDs, emails, domains and near-identical letter templates become shared nodes. **Rings are detected inside Neo4j** with iterative Cypher label propagation. Brand names are shown but never used for linking. The page shows an interactive network graph (Cytoscape.js), ring cards (victims, money lost, brands faked, active days) and an identifier lookup. The scam checker and X-Ray both flag "Linked to Fraud Ring #N". Without Neo4j the same algorithm runs in memory.

| Env var | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` | Turns on the Claude vision layer of Offer X-Ray (`XRAY_MODEL` overrides the model, default `claude-opus-5-5`). Each X-Ray of a new document is a billed API call. |
| `NEO4J_URI`, `NEO4J_USERNAME` (or `NEO4J_USER`), `NEO4J_PASSWORD`, `NEO4J_DATABASE` — exactly the keys in the credentials file Aura lets you download | Use Neo4j (e.g. a free AuraDB instance, `neo4j+s://xxxx.databases.neo4j.io`) for the ring graph. Nodes are written under the `:HV` label. |

Local Neo4j for development: `docker run -d -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=neo4j/<choose-a-password> neo4j:5`, then set `NEO4J_URI=bolt://localhost:7687`.

## Project layout
```
server/index.js       app, auth, careers, tools, grievances
server/trust.js       registry, salary sharing, checks, blacklist, admin
server/scamEngine.js  risk engine
server/util.js        hashing, IDs, fingerprinting, masking
server/ats.js         resume checker
server/db.js          schema (SQLite)
server/seed.js        demo data
public/               pages + css/js
```

## Security & accountability
- **Email ownership (OTP):** 6-digit codes, stored hashed, valid for 10 minutes, at most 5 tries, at most 5 codes per email per hour. Required for:
  - candidates, before they can see, accept or share offers matched to their email (stops someone signing up with another person's email to read their letter)
  - employers, before posting jobs or being verified (free-mail domains can never be verified)
  - blacklist reporters and disputing parties
- **Password reset** by OTP; it logs the account out everywhere. Reset requests give the same reply whether or not the account exists.
- **CSRF:** every state-changing API call needs the `X-HV` header and a same-origin `Origin`. Cookies are HttpOnly, SameSite=Lax, and Secure over https.
- **Field-level tamper detection:** an uploaded or pasted letter is compared with its registry record (name, employer, designation, location, joining date, CTC) without revealing the CTC. Letters copied from a registered one with the ID removed are caught by text fingerprint.
- **Public transparency report** (`/transparency`): live outcome stats and an append-only log of every blacklist, dispute and employer-verification decision.

Still open: payments, file malware scanning, a live MCA/GST API, and persistent storage on the free hosting plan.

## Deploy on Render
`render.yaml` is a Render Blueprint. In the Render dashboard choose **New → Blueprint**, pick this repo, and apply.
- Runs on the free plan. The SQLite database is **ephemeral** there: it re-seeds demo data on each deploy or restart. To keep data, switch to a paid plan with a persistent disk (see the comments in `render.yaml`).
- The admin password is generated by Render (`ADMIN_PASSWORD`, under the service's **Environment** tab).
- The free plan sleeps after 15 minutes idle, so the first request after that takes ~30–60 s.
