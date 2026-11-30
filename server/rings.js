// Fraud Ring Radar: links scam reports and high-risk offer checks that share phone numbers,
// UPI IDs, emails, domains or letter templates into "fraud rings" (connected components).
//
// Storage + detection: Neo4j when NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD are set. The graph is
// written under the :HV label and rings are found *inside Neo4j* with an iterative Cypher label-
// propagation (min-id over neighbours until stable). Brand nodes (e.g. "TCS") are shown but never
// used for linking, because unrelated gangs impersonate the same brands.
// Without Neo4j the same graph and algorithm run in memory, so the feature always works.
const { all } = require('./db');
const U = require('./util');

let neo4j = null;
let driver = null;
const neoUser = () => process.env.NEO4J_USER || process.env.NEO4J_USERNAME; // Aura's credential file uses NEO4J_USERNAME
const neoConfigured = () => !!(process.env.NEO4J_URI && neoUser() && process.env.NEO4J_PASSWORD);
function getDriver() {
  if (!neoConfigured()) return null;
  if (!driver) {
    neo4j = require('neo4j-driver');
    driver = neo4j.driver(process.env.NEO4J_URI, neo4j.auth.basic(neoUser(), process.env.NEO4J_PASSWORD), { connectionTimeout: 8000 });
  }
  return driver;
}
const DB = () => process.env.NEO4J_DATABASE || undefined;

const FREE_MAIL = new Set(['gmail.com', 'yahoo.com', 'yahoo.co.in', 'hotmail.com', 'outlook.com', 'live.com', 'rediffmail.com', 'aol.com', 'icloud.com', 'protonmail.com', 'proton.me', 'ymail.com', 'zoho.com']);
const BRAND_WORDS = ['tcs', 'tata consultancy', 'infosys', 'wipro', 'accenture', 'cognizant', 'hcl', 'tech mahindra', 'capgemini', 'deloitte', 'amazon', 'google', 'microsoft', 'flipkart', 'reliance', 'ibm', 'emirates', 'qatar airways', 'air india', 'indigo', 'hdfc', 'icici', 'zomato', 'swiggy'];
const UPI_RE = /\b[a-z0-9._-]{2,}@(okaxis|oksbi|okhdfcbank|okicici|ybl|paytm|upi|ibl|axl|apl|fbl|axisbank|sbi|kotak|icici|hdfcbank)\b/gi;
const PHONE_RE = /(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/g;

const LINK_TYPES = ['Phone', 'Upi', 'Email', 'Domain', 'Template'];
const mask = (type, v) => {
  if (type === 'Phone') return `••••••${v.slice(-4)}`;
  if (type === 'Email' || type === 'Upi') { const [a, b] = v.split('@'); return `${a.slice(0, 2)}•••@${b}`; }
  return v;
};

// ---------- build the graph from the relational store ----------
function buildGraph() {
  const nodes = new Map();
  const edges = [];
  const node = (type, value, props = {}) => {
    const key = `${type}:${value}`;
    if (!nodes.has(key)) nodes.set(key, { key, type, value, ...props });
    return key;
  };
  const link = (from, to, rel) => edges.push({ from, to, rel });
  const ident = (owner, { email, phone, upi, domain, company, text }) => {
    const e = U.normEmail(email);
    if (e && e.includes('@')) {
      link(owner, node('Email', e), 'USES');
      const d = U.rootDomain(e);
      if (d && !FREE_MAIL.has(d)) link(owner, node('Domain', d), 'USES');
    }
    const d2 = U.rootDomain(domain || '');
    if (d2 && !FREE_MAIL.has(d2)) link(owner, node('Domain', d2), 'USES');
    for (const p of [phone, ...(String(text || '').match(PHONE_RE) || [])]) { const n = U.normPhone(p); if (n.length === 10) link(owner, node('Phone', n), 'USES'); }
    for (const u of [upi, ...(String(text || '').match(UPI_RE) || [])]) { const n = U.normUpi(u); if (n && n.includes('@')) link(owner, node('Upi', n), 'USES'); }
    const blob = `${company || ''} ${text || ''}`.toLowerCase().replace(/(google|amazon|samsung|apple) pay/g, '');
    for (const b of BRAND_WORDS) if (new RegExp(`\\b${b}\\b`).test(blob)) link(owner, node('Brand', b === 'tata consultancy' ? 'tcs' : b), 'IMPERSONATES');
    if (company && !BRAND_WORDS.some((b) => company.toLowerCase().includes(b))) link(owner, node('Brand', company.trim()), 'IMPERSONATES');
  };

  const fps = [];
  for (const r of all("SELECT * FROM blacklist_reports WHERE status IN ('verified','disputed')")) {
    const k = node('Report', r.public_id, { amount: r.amount_lost || 0, scam_type: r.scam_type, at: r.created_at, status: r.status });
    ident(k, { email: r.entity_email, phone: r.entity_phone, upi: r.entity_upi, domain: r.entity_domain, company: r.entity_company, text: r.offer_text });
    if (r.fingerprint) fps.push({ key: k, fp: U.parseFp(r.fingerprint) });
  }
  for (const c of all("SELECT public_id, input, fingerprint, created_at, company_name FROM checks WHERE verdict='high'")) {
    let inp = {};
    try { inp = JSON.parse(c.input || '{}'); } catch { /* ignore */ }
    const k = node('Sighting', c.public_id, { at: c.created_at });
    ident(k, { email: inp.recruiterEmail, phone: inp.recruiterPhone, domain: inp.website, company: c.company_name, text: inp.offerText });
    if (c.fingerprint) fps.push({ key: k, fp: U.parseFp(c.fingerprint) });
  }
  // cluster near-identical letters into Template nodes (greedy, Jaccard >= 0.45)
  const clusters = [];
  for (const it of fps) {
    if (!it.fp) continue;
    const c = clusters.find((cl) => U.similarity(cl.rep, it.fp) >= 0.45);
    if (c) c.members.push(it.key); else clusters.push({ rep: it.fp, members: [it.key] });
  }
  clusters.filter((c) => c.members.length >= 2).forEach((c, i) => {
    const t = node('Template', `T${i + 1}`, { size: c.members.length });
    for (const m of c.members) link(m, t, 'SENT');
  });
  // de-duplicate edges
  const seen = new Set();
  return { nodes, edges: edges.filter((e) => { const k = `${e.from}|${e.rel}|${e.to}`; if (seen.has(k)) return false; seen.add(k); return true; }) };
}

// ---------- ring detection: in memory ----------
function componentsInMemory(graph) {
  const parent = new Map();
  const find = (x) => { while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); } return x; };
  for (const k of graph.nodes.keys()) parent.set(k, k);
  for (const e of graph.edges) {
    if (e.rel === 'IMPERSONATES') continue;
    const a = find(e.from); const b = find(e.to);
    if (a !== b) parent.set(a < b ? b : a, a < b ? a : b);
  }
  const comp = new Map();
  for (const k of graph.nodes.keys()) if (graph.nodes.get(k).type !== 'Brand') comp.set(k, find(k));
  return comp;
}

// ---------- ring detection: in Neo4j (Cypher label propagation) ----------
async function componentsInNeo4j(graph) {
  const session = getDriver().session({ database: DB() });
  try {
    await session.run('CREATE INDEX hv_key IF NOT EXISTS FOR (n:HV) ON (n.key)');
    await session.run('MATCH (n:HV) DETACH DELETE n');
    const byType = {};
    for (const n of graph.nodes.values()) (byType[n.type] ||= []).push({ key: n.key, value: n.value, amount: n.amount || 0, at: n.at || null, scam_type: n.scam_type || null });
    for (const [type, rows] of Object.entries(byType)) {
      // label comes from a fixed whitelist, never from user input
      if (!['Report', 'Sighting', 'Phone', 'Upi', 'Email', 'Domain', 'Template', 'Brand'].includes(type)) continue;
      await session.run(`UNWIND $rows AS r CREATE (n:HV:${type}) SET n = r`, { rows });
    }
    for (const rel of ['USES', 'SENT', 'IMPERSONATES']) {
      const rows = graph.edges.filter((e) => e.rel === rel).map((e) => ({ from: e.from, to: e.to }));
      if (rows.length) await session.run(`UNWIND $rows AS r MATCH (a:HV {key: r.from}), (b:HV {key: r.to}) CREATE (a)-[:${rel}]->(b)`, { rows });
    }
    // Label propagation: every node takes the smallest component id among its neighbours until stable.
    await session.run('MATCH (n:HV) WHERE NOT n:Brand SET n.comp = n.key');
    for (let i = 0; i < 30; i++) {
      const res = await session.run(`
        MATCH (a:HV)-[:USES|SENT]-(b:HV)
        WITH a, min(b.comp) AS m WHERE m < a.comp
        SET a.comp = m
        RETURN count(a) AS changed`);
      if (res.records[0].get('changed').toNumber() === 0) break;
    }
    const res = await session.run('MATCH (n:HV) WHERE n.comp IS NOT NULL RETURN n.key AS key, n.comp AS comp');
    return new Map(res.records.map((r) => [r.get('key'), r.get('comp')]));
  } finally { await session.close(); }
}

async function writeRingNumbers(map) {
  const session = getDriver().session({ database: DB() });
  try {
    await session.run('MATCH (n:HV) REMOVE n.ring');
    await session.run('UNWIND $rows AS r MATCH (n:HV {comp: r.comp}) SET n.ring = r.ring', { rows: map });
  } finally { await session.close(); }
}

// ---------- summarise ----------
let state = { engine: 'memory', built_at: null, rings: [], graph: { nodes: [], edges: [] }, byKey: new Map(), error: null };

function summarise(graph, comp) {
  const groups = new Map();
  for (const [key, c] of comp) (groups.get(c) || groups.set(c, []).get(c)).push(key);
  const rings = [];
  for (const [c, keys] of groups) {
    const ns = keys.map((k) => graph.nodes.get(k));
    const reports = ns.filter((n) => n.type === 'Report');
    if (!reports.length) continue; // a ring must be anchored on evidence-verified reports
    const sightings = ns.filter((n) => n.type === 'Sighting');
    const keySet = new Set(keys);
    const brands = [...new Set(graph.edges.filter((e) => e.rel === 'IMPERSONATES' && keySet.has(e.from)).map((e) => graph.nodes.get(e.to).value))];
    const times = [...reports, ...sightings].map((n) => n.at).filter(Boolean).sort();
    const count = (t) => ns.filter((n) => n.type === t).length;
    const amount = reports.reduce((s, n) => s + (n.amount || 0), 0);
    rings.push({
      comp: c, keys, reports: reports.length, sightings: sightings.length, amount_lost: amount,
      brands: brands.map((b) => (b.length <= 4 ? b.toUpperCase() : b.replace(/\b\w/g, (x) => x.toUpperCase()))),
      phones: count('Phone'), upis: count('Upi'), emails: count('Email'), domains: count('Domain'), templates: count('Template'),
      scam_types: [...new Set(reports.map((n) => n.scam_type).filter(Boolean))],
      first_seen: times[0] || null, last_seen: times[times.length - 1] || null,
      active_days: times.length ? Math.max(1, Math.round((new Date(times[times.length - 1].replace(' ', 'T') + 'Z') - new Date(times[0].replace(' ', 'T') + 'Z')) / 86400000)) : 0,
    });
  }
  rings.sort((a, b) => b.amount_lost - a.amount_lost || b.reports - a.reports);
  rings.forEach((r, i) => {
    r.number = i + 1;
    r.risk = r.reports >= 3 || r.amount_lost >= 50000 ? 'critical' : r.reports >= 2 || r.sightings >= 2 ? 'high' : 'medium';
  });
  return rings;
}

function publicGraph(graph, rings) {
  const ringOf = new Map();
  for (const r of rings) for (const k of r.keys) ringOf.set(k, r.number);
  const keep = new Set(ringOf.keys());
  const edges = graph.edges.filter((e) => keep.has(e.from) && (keep.has(e.to) || e.rel === 'IMPERSONATES'));
  for (const e of edges) keep.add(e.to);
  // identifiers seen only in unverified user checks are masked
  const verifiedIds = new Set(graph.edges.filter((e) => graph.nodes.get(e.from).type === 'Report').map((e) => e.to));
  const nodes = [...keep].map((k) => {
    const n = graph.nodes.get(k);
    const hide = LINK_TYPES.includes(n.type) && n.type !== 'Template' && !verifiedIds.has(k);
    let label = n.value;
    if (n.type === 'Sighting') label = 'Unreported victim check';
    else if (n.type === 'Template') label = `Letter template ${n.value}`;
    else if (hide) label = mask(n.type, n.value);
    else if (n.type === 'Brand') label = n.value.length <= 4 ? n.value.toUpperCase() : n.value;
    return { id: k, type: n.type, label, ring: ringOf.get(k) || null, amount: n.amount || 0, scam_type: n.scam_type || null, masked: hide };
  });
  return { nodes, edges: edges.map((e) => ({ source: e.from, target: e.to, rel: e.rel })) };
}

async function rebuild() {
  const graph = buildGraph();
  let comp; let engine = 'memory'; let error = null;
  if (neoConfigured()) {
    try { comp = await componentsInNeo4j(graph); engine = 'neo4j'; } catch (e) { error = `Neo4j unavailable (${e.code || e.message}); using in-memory engine`; }
  }
  if (!comp) comp = componentsInMemory(graph);
  const rings = summarise(graph, comp);
  if (engine === 'neo4j') {
    try { await writeRingNumbers(rings.map((r) => ({ comp: r.comp, ring: r.number }))); } catch (e) { error = `Could not write ring ids to Neo4j: ${e.message}`; }
  }
  const byKey = new Map();
  for (const r of rings) for (const k of r.keys) byKey.set(k, r);
  state = { engine, built_at: new Date().toISOString(), rings, graph: publicGraph(graph, rings), byKey, error };
  console.log(`[rings] ${rings.length} ring(s) via ${engine}${error ? ` — ${error}` : ''}`);
  return state;
}

let timer = null;
let building = null;
function scheduleRebuild(delay = 1500) {
  clearTimeout(timer);
  timer = setTimeout(() => { building = rebuild().catch((e) => console.error('[rings] rebuild failed', e)).finally(() => { building = null; }); }, delay);
}
async function ready() { if (building) await building; if (!state.built_at) await rebuild(); return state; }

// Which ring (if any) do these identifiers belong to? Uses a Cypher lookup when Neo4j is live.
async function lookup({ phones = [], upis = [], emails = [], domains = [] }) {
  await ready();
  const keys = [
    ...phones.map((p) => U.normPhone(p)).filter((p) => p.length === 10).map((p) => `Phone:${p}`),
    ...upis.map((u) => `Upi:${U.normUpi(u)}`),
    ...emails.map((e) => `Email:${U.normEmail(e)}`),
    ...domains.map((d) => U.rootDomain(d)).filter((d) => d && !FREE_MAIL.has(d)).map((d) => `Domain:${d}`),
  ];
  if (!keys.length) return null;
  let hitKeys = keys.filter((k) => state.byKey.has(k));
  if (state.engine === 'neo4j') {
    try {
      const session = getDriver().session({ database: DB() });
      try {
        const res = await session.run('MATCH (n:HV) WHERE n.key IN $keys AND n.ring IS NOT NULL RETURN n.key AS key', { keys });
        hitKeys = res.records.map((r) => r.get('key'));
      } finally { await session.close(); }
    } catch { /* fall back to the in-memory copy */ }
  }
  if (!hitKeys.length) return null;
  const ring = state.byKey.get(hitKeys[0]);
  if (!ring) return null;
  const { keys: _k, comp: _c, ...pub } = ring;
  return { ...pub, matched: hitKeys.map((k) => k.split(':').slice(1).join(':')) };
}

function overview() {
  return {
    engine: state.engine, neo4j_configured: neoConfigured(), error: state.error, built_at: state.built_at,
    rings: state.rings.map(({ keys, comp, ...r }) => r),
    graph: state.graph,
    cypher: {
      propagation: 'MATCH (a:HV)-[:USES|SENT]-(b:HV)\nWITH a, min(b.comp) AS m WHERE m < a.comp\nSET a.comp = m\nRETURN count(a) AS changed   // repeated until 0',
      ring_detail: 'MATCH (n:HV {ring: $ring})-[r]->(m:HV)\nRETURN n, r, m',
      lookup: 'MATCH (n:HV) WHERE n.key IN $identifiers AND n.ring IS NOT NULL\nRETURN n.key, n.ring',
    },
  };
}

module.exports = { rebuild, scheduleRebuild, ready, lookup, overview, neoConfigured };
