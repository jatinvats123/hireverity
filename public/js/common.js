// Shared front-end helpers for every HireVerity page
// Apply the visitor's saved light/dark choice before the page is drawn (no saved choice = follow the device).
(() => { try { const t = localStorage.getItem('hv-theme'); if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t; } catch { /* storage blocked */ } })();
const HV = (() => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const qs = (k) => new URLSearchParams(location.search).get(k);
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  async function api(path, opts = {}) {
    const init = { method: opts.method || (opts.body ? 'POST' : 'GET'), headers: { 'X-HV': '1' }, credentials: 'same-origin' };
    if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
    const res = await fetch(path, init);
    let data = {};
    try { data = await res.json(); } catch { /* empty */ }
    if (!res.ok) { const e = new Error(data.error || `Request failed (${res.status})`); e.status = res.status; e.data = data; throw e; }
    return data;
  }

  let meCache;
  async function me() {
    if (meCache === undefined) { try { meCache = await api('/api/auth/me'); } catch { meCache = { user: null }; } }
    return meCache;
  }

  function toast(msg, err = false) {
    let box = document.getElementById('toast');
    if (!box) { box = document.createElement('div'); box.id = 'toast'; document.body.appendChild(box); }
    const t = document.createElement('div');
    t.className = `toast${err ? ' err' : ''}`; t.textContent = msg; box.appendChild(t);
    setTimeout(() => t.remove(), 3800);
  }

  const inr = (n) => (n || n === 0 ? `₹${Number(n).toLocaleString('en-IN')}` : '—');
  const lpa = (n) => (n ? `${(n / 100000).toFixed(n % 100000 ? 1 : 0)} LPA` : '');
  const salaryRange = (a, b) => (a || b ? `₹${lpa(a) || '?'} – ${lpa(b) || '?'}`.replace(' LPA –', ' –') : 'Salary not disclosed');
  const date = (s) => (s ? new Date(s.replace(' ', 'T') + (s.length <= 10 ? '' : 'Z')).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' }) : '—');
  const ago = (s) => {
    if (!s) return '';
    const d = (Date.now() - new Date(s.replace(' ', 'T') + 'Z').getTime()) / 86400000;
    if (d < 1) return 'today'; if (d < 2) return 'yesterday'; if (d < 30) return `${Math.floor(d)} days ago`; return date(s);
  };
  const initials = (n) => String(n || '?').split(/\s+/).slice(0, 2).map((p) => p[0]).join('').toUpperCase();

  function fileToPayload(file) {
    return new Promise((resolve, reject) => {
      if (file.size > 10 * 1024 * 1024) return reject(new Error('File too large (max 10 MB).'));
      const r = new FileReader();
      r.onload = () => resolve({ name: file.name, mime: file.type || 'application/octet-stream', base64: String(r.result).split(',')[1] });
      r.onerror = () => reject(r.error);
      r.readAsDataURL(file);
    });
  }
  async function sha256File(file) {
    const buf = await file.arrayBuffer();
    const h = await crypto.subtle.digest('SHA-256', buf);
    return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // Lazy-load pdf.js to read text + metadata from PDFs in the browser (file never needs OCR on server)
  let pdfjsP;
  function loadPdfJs() {
    pdfjsP ||= new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js';
      s.onload = () => { window.pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js'; resolve(window.pdfjsLib); };
      s.onerror = () => reject(new Error('Could not load PDF reader'));
      document.head.appendChild(s);
    });
    return pdfjsP;
  }
  async function pdfInfo(file) {
    try {
      const lib = await loadPdfJs();
      const doc = await lib.getDocument({ data: await file.arrayBuffer() }).promise;
      let text = '';
      for (let i = 1; i <= Math.min(doc.numPages, 6); i++) {
        const page = await doc.getPage(i);
        const c = await page.getTextContent();
        text += c.items.map((it) => it.str).join(' ') + '\n';
      }
      const m = (await doc.getMetadata()).info || {};
      return { text: text.trim(), meta: { producer: m.Producer || '', creator: m.Creator || '', creationDate: m.CreationDate || '', modDate: m.ModDate || '' } };
    } catch { return { text: '', meta: null }; }
  }

  function openModal(id) { document.getElementById(id).classList.add('open'); }
  function closeModal(id) { document.getElementById(id).classList.remove('open'); }
  document.addEventListener('click', (e) => {
    if (e.target.classList?.contains('modal-bg')) e.target.classList.remove('open');
    const c = e.target.closest?.('[data-close]');
    if (c) c.closest('.modal-bg').classList.remove('open');
  });

  const VERDICT = {
    high: { label: 'High Risk Detected', cls: 'bad', color: 'var(--bad)', blurb: 'Strong fraud indicators found. Do not pay, resign or share documents.' },
    review: { label: 'Review Recommended', cls: 'warn', color: 'var(--warn)', blurb: 'Some details could not be confirmed. Verify directly with the employer before acting.' },
    lower: { label: 'Lower Risk Detected', cls: 'ok', color: 'var(--ok)', blurb: 'No major red flags. This is not a guarantee — keep verifying through official channels.' },
    insufficient: { label: 'Insufficient Evidence', cls: '', color: 'var(--muted)', blurb: 'Not enough information to judge. Add the recruiter email, offer text or the letter file.' },
  };
  const SEV = { critical: ['Critical', 'bad'], high: ['High', 'bad'], medium: ['Medium', 'warn'], low: ['Low', 'warn'], info: ['Info', 'info'], positive: ['Good sign', 'ok'] };

  function otpNotice(r, email) {
    if (r?.error) return `<div class="alert bad" role="status" style="margin-top:8px">${esc(r.error)}</div>`;
    if (r?.already) return '<div class="alert ok" role="status" style="margin-top:8px">Email address already verified.</div>';
    if (r?.demo_code) return `<div class="alert warn" role="status" style="margin-top:8px"><b>Demo mode.</b> Your verification code is <b class="mono">${esc(r.demo_code)}</b>.</div>`;
    if (r?.sent === true) return `<div class="alert info" role="status" style="margin-top:8px">We sent a 6-digit code to <b>${esc(email || 'you')}</b>. It expires in 10 minutes.</div>`;
    return '<div class="alert warn" role="status" style="margin-top:8px">Email delivery could not be confirmed. Try requesting a new code.</div>';
  }

  function renderSignals(signals) {
    if (!signals.length) return '<p class="muted">No signals.</p>';
    return signals.map((s) => `<div class="signal">
      <div><span class="badge ${SEV[s.severity]?.[1] || ''}">${SEV[s.severity]?.[0] || s.severity}</span><div class="hint">${esc(s.pillar)}</div></div>
      <div><div class="t">${esc(s.title)}</div><div class="d">${esc(s.detail)}</div>${s.advice ? `<div class="a">👉 ${esc(s.advice)}</div>` : ''}</div>
    </div>`).join('');
  }

  async function shell(active) {
    const { user } = await me();
    const logo = '<a class="logo" href="/"><img class="logo-mark" src="/hireverity-logo.png" width="32" height="32" alt="">HireVerity</a>';
    const links = [
      ['jobs', '/jobs', 'Find jobs'], ['check', '/check', 'Scam Checker'], ['verify', '/verify', 'Verify Offer'],
      ['blacklist', '/blacklist', 'Fraud Blacklist'], ['salary', '/salary', 'Salary'], ['xray', '/xray', 'Offer X-Ray'], ['rings', '/rings', 'Ring Radar'], ['employers', '/employers', 'For Employers'],
    ];
    const right = user
      ? `<a class="btn ghost sm hide-sm" href="${user.role === 'admin' ? '/admin' : '/dashboard'}">${user.role === 'admin' ? 'Admin' : 'Dashboard'}</a>
         <button class="btn soft sm" id="logoutBtn">Log out</button>`
      : `<a class="btn ghost sm" href="/login">Log in</a><a class="btn sm hide-sm" href="/register">Join free</a>`;
    const SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
    const MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z"/></svg>';
    const toggle = `<button class="theme-toggle" id="themeToggle" type="button" role="switch" aria-checked="false" aria-label="Dark mode" title="Switch light / dark"><span class="tt-track"><span class="tt-knob"><span class="tt-sun">${SUN}</span><span class="tt-moon">${MOON}</span></span></span></button>`;
    const header = document.createElement('header');
    header.className = 'site-header';
    header.innerHTML = `<div class="container nav">
      ${logo}
      <nav class="nav-links" id="navLinks">${links.map(([k, h, t]) => `<a href="${h}" class="${k === active ? 'active' : ''}">${t}</a>`).join('')}
        ${user ? `<a href="${user.role === 'admin' ? '/admin' : '/dashboard'}">${user.role === 'admin' ? 'Admin' : 'My dashboard'}</a>` : ''}</nav>
      <div class="nav-right">${toggle}${right}</div>
      <button class="menu-btn" id="menuBtn" aria-label="Menu">☰</button></div>`;
    document.body.prepend(header);
    $('#menuBtn').onclick = () => $('#navLinks').classList.toggle('open');
    const sysDark = matchMedia('(prefers-color-scheme: dark)');
    const isDark = () => (document.documentElement.dataset.theme || (sysDark.matches ? 'dark' : 'light')) === 'dark';
    const syncToggle = () => $('#themeToggle').setAttribute('aria-checked', String(isDark()));
    syncToggle();
    sysDark.addEventListener?.('change', syncToggle);
    $('#themeToggle').onclick = () => {
      const next = isDark() ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem('hv-theme', next); } catch { /* storage blocked: still switches for this page */ }
      syncToggle();
      window.dispatchEvent(new CustomEvent('hv-theme', { detail: next }));
    };
    $('#logoutBtn')?.addEventListener('click', async () => { await api('/api/auth/logout', { method: 'POST' }); location.href = '/'; });

    const footer = document.createElement('footer');
    footer.className = 'site-footer';
    footer.innerHTML = `<div class="container"><div class="cols">
      <div>${logo}
        <p class="muted" style="margin-top:10px">Trusted hiring for India and beyond. Candidates never pay to apply, get hired or receive an offer.</p></div>
      <div><h4>Candidates</h4><ul><li><a href="/jobs">Find jobs</a></li><li><a href="/ats">ATS resume check</a></li><li><a href="/salary">Salary insights</a></li><li><a href="/ats">ATS resume check</a></li><li><a href="/register">Create profile</a></li></ul></div>
      <div><h4>Trust</h4><ul><li><a href="/check">Offer scam checker</a></li><li><a href="/verify">Verify offer letter</a></li><li><a href="/blacklist">Fraud blacklist</a></li><li><a href="/transparency">Transparency report</a></li><li><a href="/trust">Trust center &amp; grievance</a></li></ul></div>
      <div><h4>Employers</h4><ul><li><a href="/employers">Why HireVerity</a></li><li><a href="/register?role=employer">Post a job free</a></li><li><a href="/employers#registry">Issue verifiable offers</a></li></ul></div>
    </div><div class="hr"></div><div class="row between"><small>© ${new Date().getFullYear()} HireVerity. Risk results are heuristic guidance, not legal findings.</small>
      <small>Grievances acknowledged within 24h · resolved within 15 days · <a href="/trust#grievance">Raise a grievance</a></small></div></div>`;
    document.body.appendChild(footer);
    return user;
  }

  return { loadPdfJs, otpNotice, esc, qs, $, $$, api, me, toast, inr, lpa, salaryRange, date, ago, initials, fileToPayload, sha256File, pdfInfo, openModal, closeModal, VERDICT, SEV, renderSignals, shell };
})();
