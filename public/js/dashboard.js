// Dashboard for candidates and employers
(async () => {
  const { esc, $, $$, api, toast } = HV;
  const user = await HV.shell('');
  if (!user) { location.href = '/login?next=/dashboard'; return; }
  if (user.role === 'admin') { location.href = '/admin'; return; }
  const { company } = await HV.me();
  $('#hello').textContent = `Hi, ${user.name.split(' ')[0]}`;
  $('#roleLabel').textContent = user.role === 'employer' ? `Employer · ${company?.name || ''}` : 'Candidate';

  const modal = (title, html) => { $('#mTitle').textContent = title; $('#mBody').innerHTML = html; HV.openModal('m'); };
  const tabs = user.role === 'candidate'
    ? [['apps', 'Applications'], ['offers', 'My offers & salary sharing'], ['profile', 'Profile'], ['saved', 'Saved jobs']]
    : [['company', 'Company & verification'], ['jobs', 'Jobs'], ['pipeline', 'Pipeline'], ['offers', 'Offer registry']];
  let current = location.hash.slice(1) || tabs[0][0];
  function renderTabs() {
    $('#tabs').innerHTML = tabs.map(([k, t]) => `<button class="tab ${k === current ? 'active' : ''}" data-k="${k}">${t}</button>`).join('');
    $$('#tabs .tab').forEach((b) => b.onclick = () => { current = b.dataset.k; location.hash = current; renderTabs(); show(); });
  }
  const statusBadge = (s) => {
    const m = { applied: '', screening: 'info', interview: 'brand', offer: 'ok', hired: 'ok', rejected: 'bad', withdrawn: '', active: 'ok', superseded: 'warn', revoked: 'bad',
      pending: 'warn', verified: 'ok', accepted: 'ok', declined: 'bad' };
    return `<span class="badge ${m[s] ?? ''}">${esc(s)}</span>`;
  };

  // ======================= CANDIDATE =======================
  async function candApps() {
    const { applications } = await api('/api/me/applications');
    $('#panel').innerHTML = `<div class="card"><div class="row between"><h3>My applications</h3><a class="btn sm" href="/jobs">Find more jobs</a></div>
      ${applications.length ? `<div class="table-wrap"><table><tr><th>Job</th><th>Company</th><th>Status</th><th>Applied</th><th></th></tr>
      ${applications.map((a) => `<tr><td><a href="/job?id=${a.job_id}">${esc(a.title)}</a><div class="hint">${esc(a.location)}</div></td>
        <td>${esc(a.company_name)} ${a.company_status === 'verified' ? '<span class="badge ok">✓</span>' : ''}</td><td>${statusBadge(a.status)}</td>
        <td>${HV.date(a.created_at)}</td><td>${['applied', 'screening'].includes(a.status) ? `<button class="btn ghost sm" data-wd="${a.id}">Withdraw</button>` : ''}</td></tr>`).join('')}</table></div>`
        : '<div class="empty">No applications yet.</div>'}</div>
      <div class="card"><h3>🛡️ Got an offer outside HireVerity?</h3><p class="muted">Run it through the free scam checker before paying, resigning or sharing documents.</p><a class="btn soft" href="/check">Check an offer</a></div>`;
    $$('[data-wd]').forEach((b) => b.onclick = async () => { if (!confirm('Withdraw this application?')) return; await api(`/api/applications/${b.dataset.wd}/withdraw`, { method: 'POST' }); show(); });
  }

  async function candSaved() {
    const { saved } = await api('/api/me/applications');
    $('#panel').innerHTML = `<div class="card"><h3>Saved jobs</h3>${saved.map((j) => `<div style="padding:8px 0;border-top:1px solid var(--line)"><a href="/job?id=${j.id}">${esc(j.title)}</a> <span class="muted">· ${esc(j.company_name)} · ${esc(j.location)}</span></div>`).join('') || '<div class="empty">Nothing saved yet.</div>'}</div>`;
  }

  async function candProfile() {
    const { user: u } = await api('/api/auth/me');
    $('#panel').innerHTML = `<form class="card" id="pf"><h3>Profile</h3>
      <div class="grid-2"><div class="field"><label>Full name</label><input name="name" value="${esc(u.name)}"></div><div class="field"><label>Phone</label><input name="phone" value="${esc(u.phone || '')}"></div></div>
      <div class="field"><label>Headline</label><input name="headline" value="${esc(u.headline || '')}" placeholder="e.g. Backend engineer · Node.js, AWS"></div>
      <div class="grid-2"><div class="field"><label>Location</label><input name="location" value="${esc(u.location || '')}"></div>
        <div class="field"><label>Experience (years)</label><input name="experience_years" type="number" step="0.5" min="0" value="${u.experience_years || 0}"></div></div>
      <div class="field"><label>Skills (comma separated)</label><input name="skills" value="${esc(u.skills || '')}"><div class="hint">Matched against job skills to compute your fit score for employers.</div></div>
      <div class="field"><label>Notice period</label><select name="notice_period">${[['immediate', 'Immediate'], ['15', '15 days'], ['30', '30 days'], ['60', '60 days'], ['90', '90 days']].map(([v, t]) => `<option value="${v}" ${u.notice_period === v ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
      <div class="field"><label>Resume (plain text)</label><textarea name="resume_text" style="min-height:180px">${esc(u.resume_text || '')}</textarea><div class="hint"><a href="/ats">Run the free ATS check</a> on it.</div></div>
      <div class="hr"></div><h3>💰 Salary expectation — you control who sees it</h3>
      <div class="grid-2"><div class="field"><label>Expected CTC (₹/year)</label><input name="salary_expectation" type="number" min="0" value="${u.salary_expectation || ''}"></div>
        <div class="field"><label>Visible to employers you apply to as</label><select name="salary_visibility">
          <option value="hidden" ${u.salary_visibility === 'hidden' ? 'selected' : ''}>Hidden</option><option value="band" ${u.salary_visibility === 'band' ? 'selected' : ''}>Band only (e.g. 10–15 LPA)</option>
          <option value="exact" ${u.salary_visibility === 'exact' ? 'selected' : ''}>Exact figure</option></select></div></div>
      <label class="check"><input type="checkbox" name="job_alerts" ${u.job_alerts ? 'checked' : ''}> Weekly job alerts</label>
      <button class="btn" style="margin-top:14px">Save profile</button></form>`;
    $('#pf').onsubmit = async (e) => {
      e.preventDefault();
      const fd = Object.fromEntries(new FormData(e.target)); fd.job_alerts = e.target.job_alerts.checked;
      try { await api('/api/me/profile', { method: 'PUT', body: fd }); toast('Profile saved'); } catch (err) { toast(err.message, true); }
    };
  }

  async function candOffers() {
    if (!user.email_verified) { $('#panel').innerHTML = '<div class="card empty">🔒 Verify your email above to see offer letters issued to it.</div>'; return; }
    const { offers } = await api('/api/me/offers');
    $('#panel').innerHTML = `<div class="alert info">Offers issued to <b>${esc(user.email)}</b> through the Verity Registry appear here automatically. Your salary is <b>never</b> shown on public verification — you create share links when a bank, landlord, BGV agency or embassy needs it, and you can revoke them any time.</div>`
      + (offers.map((o) => `<div class="card">
        <div class="row between"><div><h3 style="margin:0">${esc(o.designation)} · ${esc(o.company_name)} ${o.company_status === 'verified' ? '<span class="badge ok">✓ Verified employer</span>' : ''}</h3>
          <div class="hint">Registry ID <b class="mono">${esc(o.doc_id)}</b> · issued ${HV.date(o.issue_date)} · v${o.version} · joining ${esc(o.joining_date || '—')} · respond by ${esc(o.offer_expiry || '—')}</div></div>
          <div class="row">${statusBadge(o.status)} ${statusBadge(o.candidate_response)}</div></div>
        ${o.status === 'revoked' ? `<div class="alert bad" style="margin-top:10px">Revoked by employer: ${esc(o.revoke_reason)}</div>` : ''}
        ${o.status === 'superseded' ? `<div class="alert warn" style="margin-top:10px">Replaced by a newer version: <b>${esc(o.superseded_by)}</b></div>` : ''}
        <div class="row" style="margin-top:12px">
          <a class="btn ghost sm" href="/letter?id=${o.doc_id}">View / print letter</a>
          <a class="btn ghost sm" href="/verify?id=${o.doc_id}">Public verification page</a>
          ${o.status === 'active' && o.candidate_response === 'pending' ? `<button class="btn ok sm" data-resp="accepted" data-doc="${o.doc_id}">Accept offer</button><button class="btn danger sm" data-resp="declined" data-doc="${o.doc_id}">Decline</button>` : ''}
        </div>
        ${o.status === 'active' ? `<div class="hr"></div>
        <div class="row between"><h3 style="margin:0">💰 Salary sharing</h3><button class="btn sm" data-share="${o.doc_id}">+ New share link</button></div>
        <p class="hint">Your CTC on record: <b>${HV.inr(o.ctc)}</b> (only you and the employer see this).</p>
        ${o.shares.length ? `<div class="table-wrap"><table><tr><th>Shared with</th><th>Shows</th><th>Expires</th><th>Views</th><th>Link</th><th></th></tr>
          ${o.shares.map((s) => `<tr><td>${esc(s.recipient)}<div class="hint">${esc(s.purpose || '')}</div></td><td>${{ exact: 'Exact CTC', band: 'Salary band', confirm: 'Employment only' }[s.mode]}</td>
          <td>${HV.date(s.expires_at)}</td><td>${s.access_count}${s.max_views ? ` / ${s.max_views}` : ''} ${s.log.length ? `<div class="hint">last ${HV.ago(s.log[0].accessed_at)}</div>` : ''}</td>
          <td>${s.revoked ? '<span class="badge bad">revoked</span>' : `<button class="btn ghost sm" data-copy="/share?t=${s.token}">Copy link</button>`}</td>
          <td>${s.revoked ? '' : `<button class="btn ghost sm" data-revoke="${s.id}">Revoke</button>`}</td></tr>`).join('')}</table></div>` : '<p class="muted">No share links yet.</p>'}
        <label class="check" style="margin-top:10px"><input type="checkbox" data-bench="${o.doc_id}" ${o.benchmark_optin ? 'checked' : ''}> Contribute this salary <b>anonymously</b> to public benchmarks (shown only in groups of 3+).</label>` : ''}
      </div>`).join('') || '<div class="card empty">No registry offers issued to your email yet.</div>');

    $$('[data-resp]').forEach((b) => b.onclick = async () => {
      if (!confirm(`${b.dataset.resp === 'accepted' ? 'Accept' : 'Decline'} this offer? The employer and verifiers will see your response.`)) return;
      try { await api(`/api/offers/${b.dataset.doc}/respond`, { body: { response: b.dataset.resp } }); toast('Response recorded'); show(); } catch (e) { toast(e.message, true); }
    });
    $$('[data-bench]').forEach((c) => c.onchange = async () => { await api(`/api/offers/${c.dataset.bench}/benchmark`, { body: { optin: c.checked } }); toast(c.checked ? 'Added to anonymous benchmarks' : 'Removed from benchmarks'); });
    $$('[data-copy]').forEach((b) => b.onclick = async () => { await navigator.clipboard.writeText(location.origin + b.dataset.copy); toast('Link copied'); });
    $$('[data-revoke]').forEach((b) => b.onclick = async () => { if (!confirm('Revoke this link? Anyone holding it will lose access immediately.')) return; await api(`/api/shares/${b.dataset.revoke}`, { method: 'DELETE' }); show(); });
    $$('[data-share]').forEach((b) => b.onclick = () => {
      modal('Create a salary share link', `<form id="sf">
        <div class="field"><label>Who is this for? <span class="req">*</span></label><input name="recipient" required placeholder="e.g. HDFC Bank – home loan desk"></div>
        <div class="field"><label>Purpose</label><input name="purpose" placeholder="e.g. Income proof"></div>
        <div class="field"><label>What they can see</label><div class="radio-group">
          <label class="radio"><input type="radio" name="mode" value="confirm"> <span><b>Employment confirmation only</b><div class="hint">Employer, role, status, joining date. No salary.</div></span></label>
          <label class="radio"><input type="radio" name="mode" value="band" checked> <span><b>Salary band</b><div class="hint">e.g. “10–15 LPA” — enough for most rental/loan checks.</div></span></label>
          <label class="radio"><input type="radio" name="mode" value="exact"> <span><b>Exact CTC</b><div class="hint">Full annual figure.</div></span></label></div></div>
        <div class="grid-2"><div class="field"><label>Expires after (days)</label><input name="expiresInDays" type="number" min="1" max="90" value="7"></div>
          <div class="field"><label>Max views (0 = unlimited)</label><input name="maxViews" type="number" min="0" value="3"></div></div>
        <button class="btn">Create link</button></form><div id="sfOut"></div>`);
      $('#sf').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const r = await api(`/api/offers/${b.dataset.share}/shares`, { body: Object.fromEntries(new FormData(e.target)) });
          $('#sfOut').innerHTML = `<div class="alert ok" style="margin-top:12px">Link created. Every view is logged on your dashboard.<br><code>${esc(location.origin + r.url)}</code></div>
            <button class="btn soft sm" id="cp">Copy link</button>`;
          $('#cp').onclick = () => { navigator.clipboard.writeText(location.origin + r.url); toast('Copied'); };
          candOffers();
        } catch (err) { toast(err.message, true); }
      };
    });
  }

  // ======================= EMPLOYER =======================
  async function empCompany() {
    const { company: c } = await api('/api/auth/me');
    const st = { verified: ['ok', '✓ Verified employer', 'You can post unlimited jobs and issue registry offer letters.'],
      pending: ['warn', 'Verification pending', user.email_verified
        ? 'Your company email is proven. Our team is reviewing your registration ID. You can post up to 3 jobs meanwhile; registry offers unlock after verification.'
        : 'Step 1: verify your company email above (OTP). Step 2: our team reviews your registration ID. Free-mail addresses (Gmail, Yahoo…) cannot be verified.'],
      rejected: ['bad', 'Verification rejected', c.admin_note || 'Contact support.'] }[c.status];
    $('#panel').innerHTML = `<div class="alert ${st[0]}"><b>${st[1]}.</b> ${esc(st[2])}</div>
      <form class="card" id="cf"><h3>Company profile</h3>
      <div class="field"><label>Registered company name</label><input name="name" value="${esc(c.name)}"></div>
      <div class="grid-2"><div class="field"><label>Entity type</label><input name="reg_type" value="${esc(c.reg_type || '')}"></div>
        <div class="field"><label>CIN / GSTIN / LLPIN</label><input name="reg_id" value="${esc(c.reg_id || '')}"></div></div>
      <div class="grid-2"><div class="field"><label>Website</label><input name="website" value="${esc(c.website || '')}"></div>
        <div class="field"><label>Verified email domain</label><input value="@${esc(c.email_domain || '')}" disabled><div class="hint">Taken from your login email. Offers from other domains are flagged by the scam checker.</div></div></div>
      <div class="field"><label>About</label><textarea name="description">${esc(c.description || '')}</textarea></div>
      <p class="hint">Changing the company name or registration ID sends your profile back for re-verification.</p>
      <button class="btn">Save</button></form>`;
    $('#cf').onsubmit = async (e) => {
      e.preventDefault();
      try { await api('/api/me/profile', { method: 'PUT', body: { name: user.name, phone: user.phone, company: Object.fromEntries(new FormData(e.target)) } }); toast('Saved'); show(); }
      catch (err) { toast(err.message, true); }
    };
  }

  async function empJobs() {
    const { jobs } = await api('/api/employer/jobs');
    $('#panel').innerHTML = `<div class="row between" style="margin-bottom:12px"><h3 style="margin:0">Your jobs</h3><button class="btn" id="newJob">+ Post a job</button></div>
      <div class="card">${jobs.length ? `<div class="table-wrap"><table><tr><th>Title</th><th>Status</th><th>Applicants</th><th>Posted</th><th></th></tr>
      ${jobs.map((j) => `<tr><td><a href="/job?id=${j.id}">${esc(j.title)}</a><div class="hint">${esc(j.location)} · ${esc(j.work_mode)} · ${HV.salaryRange(j.salary_min, j.salary_max)}</div></td>
        <td>${statusBadge(j.status)}</td><td>${j.applicants} ${j.new_applicants ? `<span class="badge brand">${j.new_applicants} new</span>` : ''}</td><td>${HV.date(j.created_at)}</td>
        <td class="row"><button class="btn soft sm" data-pipe="${j.id}">Pipeline</button><button class="btn ghost sm" data-toggle="${j.id}" data-st="${j.status}">${j.status === 'open' ? 'Close' : 'Reopen'}</button></td></tr>`).join('')}</table></div>`
        : '<div class="empty">No jobs yet. Post your first one — it\'s free.</div>'}</div>`;
    $$('[data-pipe]').forEach((b) => b.onclick = () => { pipelineJob = b.dataset.pipe; current = 'pipeline'; location.hash = 'pipeline'; renderTabs(); show(); });
    $$('[data-toggle]').forEach((b) => b.onclick = async () => { await api(`/api/jobs/${b.dataset.toggle}/status`, { method: 'PUT', body: { status: b.dataset.st === 'open' ? 'closed' : 'open' } }); show(); });
    $('#newJob').onclick = () => {
      modal('Post a job', `<form id="jf">
        <div class="field"><label>Job title <span class="req">*</span></label><input name="title" required></div>
        <div class="grid-2"><div class="field"><label>Location</label><input name="location" placeholder="City or Remote (India)"></div>
          <div class="field"><label>Work mode</label><select name="work_mode"><option value="onsite">On-site</option><option value="hybrid">Hybrid</option><option value="remote">Remote</option></select></div></div>
        <div class="grid-2"><div class="field"><label>Job type</label><select name="job_type"><option>full-time</option><option>internship</option><option>contract</option><option>part-time</option></select></div>
          <div class="field"><label>Min. experience (years)</label><input name="experience_min" type="number" min="0" value="0"></div></div>
        <div class="grid-2"><div class="field"><label>Salary min (₹/year)</label><input name="salary_min" type="number" min="0"></div><div class="field"><label>Salary max (₹/year)</label><input name="salary_max" type="number" min="0"></div></div>
        <div class="field"><label>Notice period accepted</label><select name="notice_period"><option value="any">Any</option><option value="immediate">Immediate only</option><option value="15">Up to 15 days</option><option value="30">Up to 30 days</option><option value="60">Up to 60 days</option></select></div>
        <div class="field"><label>Skills (comma separated)</label><input name="skills" placeholder="react, typescript"></div>
        <div class="field"><label>Description</label><textarea name="description" style="min-height:140px"></textarea></div>
        <div class="field"><label>Knock-out questions (optional, up to 3)</label>
          ${[0, 1, 2].map((i) => `<div class="row" style="margin-bottom:6px"><input name="kq${i}" placeholder="e.g. Can you join within 30 days?" style="flex:1"><select name="ke${i}" style="width:130px"><option value="yes">Must be Yes</option><option value="no">Must be No</option></select></div>`).join('')}</div>
        <div class="alert info">HireVerity listings must never ask candidates for money. Listings that do are removed and the company is blacklisted.</div>
        <button class="btn">Publish job</button></form>`);
      $('#jf').onsubmit = async (e) => {
        e.preventDefault();
        const fd = Object.fromEntries(new FormData(e.target));
        fd.knockout = [0, 1, 2].map((i) => ({ q: fd[`kq${i}`], expected: fd[`ke${i}`] })).filter((k) => k.q);
        try { await api('/api/jobs', { body: fd }); HV.closeModal('m'); toast('Job published'); show(); } catch (err) { toast(err.message, true); }
      };
    };
  }

  let pipelineJob = null;
  async function empPipeline() {
    const { jobs } = await api('/api/employer/jobs');
    if (!jobs.length) { $('#panel').innerHTML = '<div class="card empty">Post a job first.</div>'; return; }
    pipelineJob ||= jobs[0].id;
    const data = await api(`/api/employer/jobs/${pipelineJob}/applicants`);
    $('#panel').innerHTML = `<div class="row" style="margin-bottom:14px"><label style="margin:0">Job</label>
      <select id="jobSel" style="max-width:380px">${jobs.map((j) => `<option value="${j.id}" ${String(j.id) === String(pipelineJob) ? 'selected' : ''}>${esc(j.title)} (${j.applicants})</option>`).join('')}</select>
      <span class="hint">Contact details unlock when you move a candidate to <b>interview</b>.</span></div>
      <div class="kanban">${data.stages.map((s) => {
    const list = data.applicants.filter((a) => a.status === s);
    return `<div class="kcol" data-stage="${s}"><h4>${s}<span>${list.length}</span></h4>${list.map((a) => `<div class="kcard" data-app="${a.id}">
          <b>${esc(a.name)}</b><div class="hint">${esc(a.headline || '')}</div>
          <div class="row" style="gap:4px;margin-top:6px">${a.fit !== null ? `<span class="badge ${a.fit >= 60 ? 'ok' : a.fit >= 30 ? 'warn' : ''}">Fit ${a.fit}%</span>` : ''}
          ${a.knockout_passed ? '' : '<span class="badge bad">Knock-out ✗</span>'}</div></div>`).join('')}</div>`;
  }).join('')}</div>`;
    $('#jobSel').onchange = (e) => { pipelineJob = e.target.value; empPipeline(); };
    $$('.kcard').forEach((k) => k.onclick = () => {
      const a = data.applicants.find((x) => String(x.id) === k.dataset.app);
      modal(a.name, `<div class="row" style="gap:6px">${statusBadge(a.status)} ${a.fit !== null ? `<span class="badge">Fit ${a.fit}%</span>` : ''} ${a.knockout_passed ? '<span class="badge ok">Passed knock-outs</span>' : '<span class="badge bad">Failed a knock-out</span>'}</div>
        <p style="margin-top:10px"><b>${esc(a.headline || '')}</b></p>
        <table><tr><th>Email</th><td>${esc(a.email)} ${a.contact_revealed ? '' : '<span class="hint">(masked until interview)</span>'}</td></tr>
        <tr><th>Phone</th><td>${esc(a.phone || '—')}</td></tr><tr><th>Location</th><td>${esc(a.location || '—')}</td></tr>
        <tr><th>Experience</th><td>${a.experience_years || 0} yrs</td></tr><tr><th>Notice</th><td>${esc(a.notice_period || '—')}</td></tr>
        <tr><th>Expected salary</th><td>${esc(a.salary_expectation)}</td></tr>
        <tr><th>Skills</th><td>${esc(a.skills || '')}<div class="hint">Matched: ${esc(a.matched_skills.join(', ') || 'none')}</div></td></tr>
        <tr><th>Knock-out answers</th><td>${data.job.knockout.map((q, i) => `${esc(q.q)} → <b>${esc(a.answers[i] || '—')}</b>`).join('<br>') || '—'}</td></tr></table>
        ${a.resume_text ? `<details style="margin-top:10px"><summary>Resume</summary><pre style="white-space:pre-wrap;font-family:inherit">${esc(a.resume_text)}</pre></details>` : ''}
        <div class="field" style="margin-top:12px"><label>Move to stage</label><select id="stSel">${data.stages.map((s) => `<option ${s === a.status ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
        <div class="field"><label>Private recruiter notes</label><textarea id="notes">${esc(a.notes || '')}</textarea></div>
        <div class="row"><button class="btn" id="saveApp">Save</button>${a.status === 'offer' ? `<button class="btn soft" id="issueFor">Issue registry offer letter →</button>` : ''}</div>`);
      $('#saveApp').onclick = async () => {
        await api(`/api/applications/${a.id}`, { method: 'PUT', body: { status: $('#stSel').value, notes: $('#notes').value } });
        HV.closeModal('m'); toast('Updated'); empPipeline();
      };
      $('#issueFor')?.addEventListener('click', () => { HV.closeModal('m'); prefill = { name: a.name, email: a.contact_revealed ? a.email : '', designation: data.job.title, location: data.job.location }; current = 'offers'; location.hash = 'offers'; renderTabs(); show(); });
    });
  }

  let prefill = null;
  async function empOffers() {
    const { company: c } = await api('/api/auth/me');
    const { offers } = await api('/api/employer/offers');
    const p = prefill || {}; prefill = null;
    $('#panel').innerHTML = `${c.status !== 'verified' ? '<div class="alert warn">Registry offer letters can be issued once your company is verified.</div>' : ''}
      <div class="grid-2" style="align-items:start">
      <form class="card" id="of"><h3>Issue a verifiable offer letter</h3>
        <p class="hint">Creates a unique Registry ID, a SHA-256 content seal and a QR code. The candidate gets it on their dashboard and can accept/decline.</p>
        <input type="hidden" name="replaceDocId" id="replaceDocId">
        <div id="replaceNote"></div>
        <div class="grid-2"><div class="field"><label>Candidate name <span class="req">*</span></label><input name="candidateName" required value="${esc(p.name || '')}"></div>
          <div class="field"><label>Candidate email <span class="req">*</span></label><input name="candidateEmail" type="email" required value="${esc(p.email || '')}"></div></div>
        <div class="grid-2"><div class="field"><label>Designation <span class="req">*</span></label><input name="designation" required value="${esc(p.designation || '')}"></div>
          <div class="field"><label>Department</label><input name="department"></div></div>
        <div class="grid-2"><div class="field"><label>Location</label><input name="location" value="${esc(p.location || '')}"></div><div class="field"><label>Joining date</label><input name="joiningDate" type="date"></div></div>
        <div class="grid-2"><div class="field"><label>Annual CTC (₹)</label><input name="ctc" type="number" min="0"><div class="hint">Private. Never shown publicly.</div></div>
          <div class="field"><label>Respond by</label><input name="offerExpiry" type="date"></div></div>
        <div class="field"><label>Additional terms (optional)</label><textarea name="terms" style="min-height:70px" placeholder="Probation, BGV conditions…"></textarea></div>
        <button class="btn" ${c.status !== 'verified' ? 'disabled' : ''}>Issue &amp; seal letter</button></form>
      <div class="card"><h3>Issued letters</h3>${offers.length ? offers.map((o) => `<div style="padding:10px 0;border-top:1px solid var(--line)">
        <div class="row between"><div><b>${esc(o.candidate_name)}</b> · ${esc(o.designation)}<div class="hint mono">${esc(o.doc_id)} · v${o.version} · ${HV.date(o.issue_date)} · verified ${o.verify_count}×</div></div>
        <div class="row" style="gap:4px">${statusBadge(o.status)} ${statusBadge(o.candidate_response)}</div></div>
        <div class="row" style="margin-top:6px;gap:6px"><a class="btn ghost sm" href="/letter?id=${o.doc_id}">Letter</a>
        ${o.status === 'active' ? `<button class="btn ghost sm" data-revise="${o.doc_id}" data-o='${esc(JSON.stringify({ n: o.candidate_name, e: o.candidate_email, d: o.designation, dep: o.department, l: o.location }))}'>Revise</button>
          <button class="btn ghost sm" data-seal="${o.doc_id}">${o.file_hash ? 'Re-seal PDF' : 'Seal final PDF'}</button><button class="btn ghost sm" data-rev="${o.doc_id}" style="color:var(--bad)">Revoke</button>` : ''}</div></div>`).join('') : '<div class="empty">No letters yet.</div>'}</div></div>`;

    $('#of').onsubmit = async (e) => {
      e.preventDefault();
      const body = Object.fromEntries(new FormData(e.target));
      try {
        const r = await api('/api/offers', { body });
        toast(`Issued ${r.doc_id}`); location.href = `/letter?id=${r.doc_id}`;
      } catch (err) {
        if (err.status === 409 && confirm(`${err.message}\n\nIssue a separate parallel offer anyway?`)) {
          const r = await api('/api/offers', { body: { ...body, allowParallel: true } }); location.href = `/letter?id=${r.doc_id}`;
        } else toast(err.message, true);
      }
    };
    $$('[data-revise]').forEach((b) => b.onclick = () => {
      const o = JSON.parse(b.dataset.o); const f = $('#of');
      f.candidateName.value = o.n; f.candidateEmail.value = o.e; f.designation.value = o.d; f.department.value = o.dep || ''; f.location.value = o.l || '';
      $('#replaceDocId').value = b.dataset.revise;
      $('#replaceNote').innerHTML = `<div class="alert warn">Revising <b>${esc(b.dataset.revise)}</b>. The old letter will be marked <b>superseded</b>.</div>`;
      f.scrollIntoView({ behavior: 'smooth' });
    });
    $$('[data-rev]').forEach((b) => b.onclick = async () => {
      const reason = prompt('Reason for revocation (visible to anyone who verifies this letter):');
      if (!reason) return;
      try { await api(`/api/offers/${b.dataset.rev}/revoke`, { body: { reason } }); toast('Revoked'); show(); } catch (e) { toast(e.message, true); }
    });
    $$('[data-seal]').forEach((b) => b.onclick = () => {
      modal('Seal the final signed PDF', `<p class="muted">Upload the exact file you send to the candidate. We store only its SHA-256 fingerprint, so anyone can later upload a copy and prove it is byte-for-byte identical (or tampered).</p>
        <input type="file" id="sealFile" accept=".pdf,.png,.jpg,.jpeg"><button class="btn" id="sealGo" style="margin-top:12px">Seal file</button><div id="sealOut"></div>`);
      $('#sealGo').onclick = async () => {
        const f = $('#sealFile').files[0]; if (!f) return toast('Choose a file', true);
        try {
          const info = f.type === 'application/pdf' ? await HV.pdfInfo(f) : { text: '' };
          const r = await api(`/api/offers/${b.dataset.seal}/file`, { body: { file: await HV.fileToPayload(f), text: info.text } });
          $('#sealOut').innerHTML = `<div class="alert ok" style="margin-top:12px">Sealed. SHA-256: <code>${r.file_hash}</code></div>`; empOffers();
        } catch (e) { toast(e.message, true); }
      };
    });
  }

  function show() {
    const fns = { apps: candApps, offers: user.role === 'candidate' ? candOffers : empOffers, profile: candProfile, saved: candSaved, company: empCompany, jobs: empJobs, pipeline: empPipeline };
    if (!tabs.some(([k]) => k === current)) current = tabs[0][0];
    (fns[current] || tabs[0][0])().catch((e) => { $('#panel').innerHTML = `<div class="alert bad">${esc(e.message)}</div>`; });
  }
  // ---- email ownership banner ----
  if (!user.email_verified) {
    const why = user.role === 'employer'
      ? 'Employers must prove they own their company email before our team can verify the company, and before posting jobs.'
      : 'Offer letters are matched to your email, so you must prove you own it before you can see offers, accept them or share salary.';
    const box = document.createElement('div');
    box.className = 'card'; box.id = 'verifyBox'; box.style.marginBottom = '16px'; box.style.borderColor = 'var(--warn)';
    box.innerHTML = `<h3>📧 Verify your email: ${esc(user.email)}</h3><p class="muted">${why}</p>
      <div class="row"><input type="text" id="otpCode" inputmode="numeric" maxlength="6" placeholder="6-digit code" style="max-width:160px">
      <button class="btn" id="otpVerify">Verify</button><button class="btn ghost" id="otpSend">Send a new code</button></div><div id="otpMsg"></div>`;
    $('#tabs').before(box);
    let demo = null;
    try { demo = JSON.parse(sessionStorage.getItem('hv_signup_otp') || 'null'); sessionStorage.removeItem('hv_signup_otp'); } catch { /* ignore */ }
    if (demo) $('#otpMsg').innerHTML = HV.otpNotice(demo, user.email);
    $('#otpSend').onclick = async () => {
      try { const r = await api('/api/auth/email/send', { method: 'POST' }); $('#otpMsg').innerHTML = HV.otpNotice(r, user.email); } catch (e) { toast(e.message, true); }
    };
    $('#otpVerify').onclick = async () => {
      try { await api('/api/auth/email/verify', { body: { code: $('#otpCode').value } }); toast('Email verified ✓'); setTimeout(() => location.reload(), 600); } catch (e) { toast(e.message, true); }
    };
  }

  if (user.role === 'employer') $('#headActions').innerHTML = '<a class="btn ghost" href="/verify">Verify a letter</a>';
  else $('#headActions').innerHTML = '<a class="btn ghost" href="/check">Check an offer</a>';
  HVGoogle.notice($('#googleFeedback'), 'link');
  HVGoogle.enabled().then((enabled) => {
    if (!enabled) return;
    if (user.google_connected) {
      $('#headActions').insertAdjacentHTML('beforeend', '<span class="badge ok">Google connected</span>');
      return;
    }
    $('#headActions').insertAdjacentHTML('beforeend', '<button class="btn ghost" id="googleConnect" type="button">Connect Google</button>');
    $('#googleConnect').onclick = () => {
      modal('Connect Google', `<form id="googleConnectForm">
        <p class="muted">Confirm your HireVerity password, then choose the Google account that uses the same email address.</p>
        <input name="username" autocomplete="username" value="${esc(user.email)}" hidden>
        <div class="field"><label for="googleConnectPassword">Current password</label>
          <input name="password" id="googleConnectPassword" type="password" autocomplete="current-password" required>
        </div>
        <button class="btn" type="submit">Continue with Google</button>
      </form>`);
      $('#googleConnectPassword').focus();
      $('#googleConnectForm').onsubmit = (event) => {
        event.preventDefault();
        const form = event.currentTarget;
        const password = form.elements.password.value;
        form.elements.password.value = '';
        HVGoogle.start(form.querySelector('button'), { intent: 'link', password, next: '/dashboard' + location.hash });
      };
    };
  });
  renderTabs(); show();
})();
