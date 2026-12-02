'use strict';
/*
 * CTI Dashboard Pro - backend (single file)
 *
 * Live sources
 *   AbuseIPDB      IP reputation blacklist + per-IP checks      (key)
 *   Feodo Tracker  botnet C2 servers, abuse.ch                  (no key)
 *   CISA KEV       known exploited vulnerabilities              (no key)
 *   AlienVault OTX threat pulses                                (key)
 *   VirusTotal     multi-engine verdict for IP lookups          (key)
 *   ip-api.com     geolocation / ISP enrichment                 (no key)
 *   RDAP           registration data (modern WHOIS)             (no key)
 *
 * Storage: MongoDB when reachable, otherwise JSON files in ./data
 */
require('dotenv').config();
const fs = require('fs');
const net = require('net');
const path = require('path');
const http = require('http');
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const { Server } = require('socket.io');
const PDFDocument = require('pdfkit');

// ───────────────────────────── configuration ─────────────────────────────
const clean = (v) => {
  const s = String(v || '').trim();
  return !s || /^YOUR_|_HERE$/i.test(s) ? '' : s;
};
const num = (v, d) => (Number.isFinite(Number(v)) && String(v || '').trim() !== '' ? Number(v) : d);

const PORT = num(process.env.PORT, 5000);
const HOST = process.env.HOST || '127.0.0.1';
const KEYS = {
  abuse: clean(process.env.ABUSEIPDB_KEY),
  otx: clean(process.env.ALIENVAULT_KEY),
  vt: clean(process.env.VIRUSTOTAL_KEY),
};
const URLS = {
  abuse: process.env.ABUSEIPDB_URL || 'https://api.abuseipdb.com/api/v2',
  otx: process.env.OTX_URL || 'https://otx.alienvault.com/api/v1',
  vt: process.env.VT_URL || 'https://www.virustotal.com/api/v3',
  feodo: process.env.FEODO_URL || 'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
  kev: process.env.KEV_URL || 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  geo: process.env.GEO_URL || 'http://ip-api.com',
  rdap: process.env.RDAP_URL || 'https://rdap.org',
};

// Free-tier friendly schedule. The AbuseIPDB blacklist endpoint only allows a
// handful of calls per day on a free key, so it is pulled every 6 hours and the
// timestamp survives restarts. Per-IP checks (1,000/day free) are budgeted.
const BLACKLIST_EVERY_MS = num(process.env.BLACKLIST_HOURS, 6) * 3600e3;
const BLACKLIST_LIMIT = num(process.env.BLACKLIST_LIMIT, 100);
const ENRICH_DAILY_CAP = num(process.env.ENRICH_DAILY_CAP, 450);
const CHECK_DAILY_CAP = num(process.env.CHECK_DAILY_CAP, 900);
const AUTO_BLOCK_SCORE = num(process.env.AUTO_BLOCK_SCORE, 0); // 0 = off
const MAX_THREATS = num(process.env.MAX_THREATS, 2000);
const MAX_ALERTS = 200;
const MAX_EVENTS = 400;
const BULK_MAX = 10;

const DATA_DIR = path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const FILES = {
  state: path.join(DATA_DIR, 'state.json'),
  threats: path.join(DATA_DIR, 'threats.json'),
  alerts: path.join(DATA_DIR, 'alerts.json'),
};

// ──────────────────────────────── helpers ────────────────────────────────
const nowIso = () => new Date().toISOString();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const severityOf = (s) => (s >= 90 ? 'Critical' : s >= 70 ? 'High' : s >= 40 ? 'Medium' : 'Low');
const utcDay = () => new Date().toISOString().slice(0, 10);
const nextUtcMidnight = () => {
  const d = new Date();
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
};
const readJson = (file, fallback) => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return fallback;
  }
};
const writeJson = (file, data) => {
  try {
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data));
    fs.renameSync(tmp, file);
  } catch (e) {
    console.warn('  ! could not write', path.basename(file), '-', e.message);
  }
};
const toIso = (v) => {
  if (!v) return undefined;
  let s = String(v).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) s += 'T00:00:00Z';
  else if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(s)) s = s.replace(' ', 'T') + 'Z';
  const t = Date.parse(s);
  return Number.isFinite(t) ? new Date(t).toISOString() : undefined;
};
const errMsg = (err) => {
  const s = err && err.response && err.response.status;
  if (s === 429) return 'Rate limit reached (HTTP 429)';
  if (s === 401 || s === 403) return `Access denied or API key rejected (HTTP ${s})`;
  if (s) return `HTTP ${s}`;
  return (err && (err.userMessage || err.code || err.message)) || 'Unknown error';
};
const userError = (message, status = 400) => Object.assign(new Error(message), { userMessage: message, status });
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const isPrivateIp = (ip) => {
  if (net.isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224;
  }
  return /^(::1$|fe80:|fc|fd)/i.test(ip);
};

// ───────────────────────────── runtime state ─────────────────────────────
const threats = new Map();
let alerts = [];
const events = [];
let eventSeq = 0;
let alertSeq = 0;
let storageName = 'JSON file';
let mongo = null;
const startedAt = Date.now();
const state = readJson(FILES.state, {});
const saveState = () => writeJson(FILES.state, state);

const sources = {
  abuseipdb: { name: 'AbuseIPDB', role: 'IP reputation blacklist and per-IP checks', needsKey: true, configured: !!KEYS.abuse, env: 'ABUSEIPDB_KEY', signup: 'https://www.abuseipdb.com/account/api' },
  feodo: { name: 'Feodo Tracker (abuse.ch)', role: 'Botnet command-and-control servers', needsKey: false, configured: true },
  kev: { name: 'CISA KEV', role: 'Known exploited vulnerabilities catalog', needsKey: false, configured: true },
  otx: { name: 'AlienVault OTX', role: 'Community threat pulses', needsKey: true, configured: !!KEYS.otx, env: 'ALIENVAULT_KEY', signup: 'https://otx.alienvault.com/api' },
  virustotal: { name: 'VirusTotal', role: 'Multi-engine verdicts for IP lookups', needsKey: true, configured: !!KEYS.vt, env: 'VIRUSTOTAL_KEY', signup: 'https://www.virustotal.com/gui/my-apikey' },
  geo: { name: 'ip-api.com', role: 'Geolocation and ISP enrichment', needsKey: false, configured: true },
  rdap: { name: 'RDAP', role: 'Registration data (WHOIS successor)', needsKey: false, configured: true },
};
for (const s of Object.values(sources)) Object.assign(s, { lastOk: null, lastError: null, lastErrorAt: null, items: 0, note: '' });

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: true } });

function logEvent(level, kind, message, extra = {}) {
  const e = { id: ++eventSeq, ts: nowIso(), level, kind, message, ...extra };
  events.unshift(e);
  if (events.length > MAX_EVENTS) events.length = MAX_EVENTS;
  io.emit('log', e);
  return e;
}
const markOk = (id, items, note) => {
  const s = sources[id];
  s.lastOk = nowIso();
  s.lastError = null;
  if (items != null) s.items = items;
  if (note != null) s.note = note;
};
const markFail = (id, err) => {
  const s = sources[id];
  s.lastError = errMsg(err);
  s.lastErrorAt = nowIso();
  logEvent('warn', 'source', `${s.name}: ${s.lastError}`);
  console.warn(`  ! ${s.name}: ${s.lastError}`);
};
let changedTimer = null;
const notifyChanged = () => {
  if (changedTimer) return;
  changedTimer = setTimeout(() => {
    changedTimer = null;
    io.emit('changed', { ts: nowIso() });
  }, 400);
};

// ──────────────────────────────── storage ────────────────────────────────
async function initStorage() {
  const uri = clean(process.env.MONGODB_URI);
  if (uri && process.env.STORAGE !== 'file') {
    let mongoose;
    try {
      mongoose = require('mongoose');
      await mongoose.connect(uri, { serverSelectionTimeoutMS: 3000 });
      const db = mongoose.connection.db;
      mongo = { threats: db.collection('pro_threats'), alerts: db.collection('pro_alerts') };
      await mongo.threats.createIndex({ ip: 1 }, { unique: true });
      const [ts, as] = await Promise.all([
        mongo.threats.find({}).toArray(),
        mongo.alerts.find({}).sort({ ts: -1 }).limit(MAX_ALERTS).toArray(),
      ]);
      for (const t of ts) {
        delete t._id;
        if (t.ip) threats.set(t.ip, t);
      }
      alerts = as.map((a) => {
        delete a._id;
        return a;
      });
      storageName = 'MongoDB';
      return;
    } catch (e) {
      mongo = null;
      if (mongoose) mongoose.disconnect().catch(() => {});
      console.warn(`  ! MongoDB not reachable (${e.message.split('\n')[0]}) - using JSON file storage`);
    }
  }
  for (const t of readJson(FILES.threats, [])) if (t && t.ip) threats.set(t.ip, t);
  alerts = readJson(FILES.alerts, []);
}
let saveTimer = null;
const scheduleFileSave = () => {
  if (mongo || saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    writeJson(FILES.threats, [...threats.values()]);
    writeJson(FILES.alerts, alerts);
  }, 800);
};
const mongoWarn = (e) => console.warn('  ! MongoDB write failed:', e.message);
function persistThreats(list) {
  if (!list.length) return;
  if (mongo) {
    const ops = list.map((t) => ({ updateOne: { filter: { ip: t.ip }, update: { $set: t }, upsert: true } }));
    mongo.threats.bulkWrite(ops, { ordered: false }).catch(mongoWarn);
  } else scheduleFileSave();
}
function removeThreats(ips) {
  if (!ips.length) return;
  ips.forEach((ip) => threats.delete(ip));
  if (mongo) mongo.threats.deleteMany({ ip: { $in: ips } }).catch(mongoWarn);
  else scheduleFileSave();
}
function persistAlert(a, isNew) {
  if (mongo) {
    if (isNew) mongo.alerts.insertOne({ ...a }).catch(mongoWarn);
    else mongo.alerts.updateOne({ id: a.id }, { $set: { ack: a.ack } }).catch(mongoWarn);
  } else scheduleFileSave();
}

// ─────────────────────────── ingest and alerting ─────────────────────────
function raiseAlert(t, message) {
  const a = {
    id: `ALT-${Date.now().toString(36).toUpperCase()}${(alertSeq++ % 1296).toString(36).toUpperCase().padStart(2, '0')}`,
    ts: nowIso(),
    ip: t.ip,
    country: t.country || '',
    type: t.type,
    severity: t.severity,
    source: t.source,
    message,
    ack: false,
  };
  alerts.unshift(a);
  if (alerts.length > MAX_ALERTS) alerts.length = MAX_ALERTS;
  persistAlert(a, true);
  io.emit('alert', a);
}

const geoQueue = new Set();

function ingest(items, sourceName, opts = {}) {
  const fresh = [];
  const touched = [];
  const ts = nowIso();
  for (const raw of items) {
    if (!raw || !net.isIP(String(raw.ip || ''))) continue;
    const it = {};
    for (const [k, v] of Object.entries(raw)) if (v !== undefined && v !== null && v !== '') it[k] = v;
    const cur = threats.get(it.ip);
    if (cur) {
      const before = JSON.stringify(cur);
      const keepType = cur.type && cur.type !== 'Unclassified' && (!it.type || it.type === 'Unclassified');
      const prev = { type: cur.type, status: cur.status, firstSeen: cur.firstSeen, source: cur.source, score: cur.score || 0 };
      Object.assign(cur, it, { status: prev.status, firstSeen: prev.firstSeen, source: prev.source });
      if (keepType) cur.type = prev.type;
      cur.score = opts.replaceScore && it.score != null ? it.score : Math.max(prev.score, it.score || 0);
      cur.sources = [...new Set([...(cur.sources || [cur.source]), sourceName])];
      cur.severity = severityOf(cur.score);
      if (JSON.stringify(cur) !== before) touched.push(cur);
    } else {
      const t = { type: 'Unclassified', score: 0, totalReports: 0, ...it, source: sourceName, sources: [sourceName], status: 'Active', firstSeen: ts };
      if (!t.lastSeen) t.lastSeen = ts;
      t.severity = severityOf(t.score);
      if (AUTO_BLOCK_SCORE > 0 && t.score >= AUTO_BLOCK_SCORE) {
        t.status = 'Blocked';
        t.blockedAt = ts;
        t.blockedBy = 'auto';
      }
      threats.set(t.ip, t);
      fresh.push(t);
    }
  }
  const all = fresh.concat(touched);
  for (const t of all) if (t.lat == null && !t.geoTried) geoQueue.add(t.ip);
  persistThreats(all);

  if (fresh.length && !opts.quiet) {
    fresh
      .slice()
      .sort((a, b) => b.score - a.score)
      .slice(0, 120)
      .reverse()
      .forEach((t) =>
        logEvent(t.severity === 'Critical' ? 'critical' : t.severity === 'High' ? 'warn' : 'info', 'detect', `${t.type === 'Unclassified' ? 'Abusive host' : t.type} ${t.ip} listed by ${sourceName}`, {
          ip: t.ip,
          country: t.country || '',
          severity: t.severity,
          score: t.score,
          source: sourceName,
        })
      );
    fresh
      .filter((t) => t.severity === 'Critical')
      .slice(0, 6)
      .forEach((t) => raiseAlert(t, `${t.type === 'Unclassified' ? 'High-confidence abusive host' : t.type} ${t.ip}${t.country ? ` (${t.country})` : ''} - score ${t.score}, source ${sourceName}`));
  }
  prune();
  if (all.length) notifyChanged();
  return { fresh: fresh.length, updated: touched.length };
}

function prune() {
  if (threats.size <= MAX_THREATS) return;
  const victims = [...threats.values()]
    .filter((t) => t.status !== 'Blocked' && !t.pinned)
    .sort((a, b) => Date.parse(a.lastSeen || a.firstSeen) - Date.parse(b.lastSeen || b.firstSeen))
    .slice(0, threats.size - MAX_THREATS)
    .map((t) => t.ip);
  removeThreats(victims);
}

// ─────────────────────────────── AbuseIPDB ───────────────────────────────
const ABUSE_CATEGORIES = {
  1: 'DNS Compromise', 2: 'DNS Poisoning', 3: 'Fraud Orders', 4: 'DDoS Attack', 5: 'FTP Brute-Force', 6: 'Ping of Death',
  7: 'Phishing', 8: 'Fraud VoIP', 9: 'Open Proxy', 10: 'Web Spam', 11: 'Email Spam', 12: 'Blog Spam', 13: 'VPN IP',
  14: 'Port Scan', 15: 'Hacking', 16: 'SQL Injection', 17: 'Spoofing', 18: 'Brute-Force', 19: 'Bad Web Bot',
  20: 'Exploited Host', 21: 'Web App Attack', 22: 'SSH', 23: 'IoT Targeted',
};
const ABUSE_GROUP = {
  1: 'DNS Abuse', 2: 'DNS Abuse', 3: 'Fraud', 4: 'DDoS', 5: 'Brute-Force', 6: 'DDoS', 7: 'Phishing', 8: 'Fraud',
  9: 'Proxy / VPN', 10: 'Spam', 11: 'Spam', 12: 'Spam', 13: 'Proxy / VPN', 14: 'Port Scan', 15: 'Hacking',
  16: 'SQL Injection', 17: 'Spoofing', 18: 'Brute-Force', 19: 'Bad Web Bot', 20: 'Exploited Host',
  21: 'Web App Attack', 22: 'SSH Brute-Force', 23: 'IoT Targeted',
};
const GENERIC_CATS = new Set([15, 18]); // almost always paired with a more specific category

function checkBudget(cap) {
  if (state.abuseDay !== utcDay()) {
    state.abuseDay = utcDay();
    state.abuseChecks = 0;
  }
  if (state.checkBlockedUntil && Date.now() < state.checkBlockedUntil) return false;
  return (state.abuseChecks || 0) < cap;
}

function parseAbuse(d) {
  const groups = {};
  const cats = {};
  for (const rp of (d.reports || []).slice(0, 400)) {
    for (const c of rp.categories || []) {
      if (ABUSE_GROUP[c]) groups[ABUSE_GROUP[c]] = (groups[ABUSE_GROUP[c]] || 0) + (GENERIC_CATS.has(c) ? 0.4 : 1);
      if (ABUSE_CATEGORIES[c]) cats[ABUSE_CATEGORIES[c]] = (cats[ABUSE_CATEGORIES[c]] || 0) + 1;
    }
  }
  const top = (m) => Object.entries(m).sort((a, b) => b[1] - a[1]);
  return {
    ip: d.ipAddress,
    country: d.countryCode || undefined,
    score: d.abuseConfidenceScore || 0,
    isp: d.isp || undefined,
    domain: d.domain || undefined,
    usageType: d.usageType || undefined,
    totalReports: d.totalReports || 0,
    distinctReporters: d.numDistinctUsers || 0,
    lastSeen: toIso(d.lastReportedAt),
    isTor: !!d.isTor,
    isWhitelisted: !!d.isWhitelisted,
    type: top(groups)[0] ? top(groups)[0][0] : undefined,
    categories: top(cats).slice(0, 5).map(([name]) => name),
  };
}

async function abuseCheck(ip, verbose) {
  if (!KEYS.abuse) throw userError('AbuseIPDB key not configured');
  if (!checkBudget(CHECK_DAILY_CAP)) throw userError('AbuseIPDB daily check budget used up - resets at 00:00 UTC', 429);
  state.abuseChecks = (state.abuseChecks || 0) + 1;
  try {
    const params = { ipAddress: ip, maxAgeInDays: 30 };
    if (verbose) params.verbose = true;
    const r = await axios.get(`${URLS.abuse}/check`, { params, headers: { Key: KEYS.abuse, Accept: 'application/json' }, timeout: 20000 });
    const remaining = Number(r.headers['x-ratelimit-remaining']);
    if (Number.isFinite(remaining)) state.abuseRemaining = remaining;
    saveState();
    sources.abuseipdb.lastOk = nowIso();
    return parseAbuse((r.data && r.data.data) || {});
  } catch (e) {
    if (e.response && e.response.status === 429) {
      const retry = Number(e.response.headers['retry-after']);
      state.checkBlockedUntil = Number.isFinite(retry) && retry > 0 ? Date.now() + retry * 1000 : nextUtcMidnight();
      state.abuseRemaining = 0;
    }
    saveState();
    throw e;
  }
}

async function refreshBlacklist() {
  if (!KEYS.abuse) return { source: 'AbuseIPDB', skipped: 'no API key in backend/.env' };
  const now = Date.now();
  if (state.blacklistBlockedUntil && now < state.blacklistBlockedUntil) {
    return { source: 'AbuseIPDB', skipped: `daily blacklist quota used - retry after ${new Date(state.blacklistBlockedUntil).toISOString().slice(11, 16)} UTC` };
  }
  if (state.blacklistAt && now - state.blacklistAt < BLACKLIST_EVERY_MS) {
    return { source: 'AbuseIPDB', skipped: `blacklist is pulled every ${BLACKLIST_EVERY_MS / 3600e3}h to stay inside the free quota - next pull ${new Date(state.blacklistAt + BLACKLIST_EVERY_MS).toISOString().slice(11, 16)} UTC` };
  }
  state.blacklistAt = now;
  saveState();
  try {
    const r = await axios.get(`${URLS.abuse}/blacklist`, { params: { limit: BLACKLIST_LIMIT }, headers: { Key: KEYS.abuse, Accept: 'application/json' }, timeout: 30000 });
    const rows = ((r.data && r.data.data) || []).slice(0, BLACKLIST_LIMIT);
    const res = ingest(
      rows.map((x) => ({ ip: x.ipAddress, country: x.countryCode, score: x.abuseConfidenceScore, lastSeen: toIso(x.lastReportedAt) })),
      'AbuseIPDB'
    );
    delete state.blacklistBlockedUntil;
    saveState();
    markOk('abuseipdb', countBySource('AbuseIPDB'));
    logEvent('ok', 'source', `AbuseIPDB blacklist pulled: ${rows.length} hosts, ${res.fresh} new`);
    return { source: 'AbuseIPDB', fresh: res.fresh, total: rows.length };
  } catch (e) {
    if (e.response && e.response.status === 429) {
      const retry = Number(e.response.headers['retry-after']);
      state.blacklistBlockedUntil = Number.isFinite(retry) && retry > 0 ? now + retry * 1000 : nextUtcMidnight();
      saveState();
    }
    markFail('abuseipdb', e);
    return { source: 'AbuseIPDB', error: errMsg(e) };
  }
}

let enrichBusy = false;
async function enrichTick(n) {
  if (enrichBusy || !KEYS.abuse || !checkBudget(ENRICH_DAILY_CAP)) return;
  enrichBusy = true;
  try {
    const todo = [...threats.values()]
      .filter((t) => !t.enriched && (t.sources || []).includes('AbuseIPDB'))
      .sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen))
      .slice(0, n);
    for (const t of todo) {
      if (!checkBudget(ENRICH_DAILY_CAP)) break;
      try {
        const d = await abuseCheck(t.ip, true);
        ingest([{ ...d, enriched: true }], 'AbuseIPDB', { quiet: true, replaceScore: true });
      } catch (e) {
        if (e.response && [401, 403, 429].includes(e.response.status)) {
          markFail('abuseipdb', e);
          break;
        }
        if (e.response && e.response.status === 422) ingest([{ ip: t.ip, enriched: true }], 'AbuseIPDB', { quiet: true });
      }
      await sleep(350);
    }
    sources.abuseipdb.items = countBySource('AbuseIPDB');
  } finally {
    enrichBusy = false;
  }
}

const countBySource = (name) => [...threats.values()].filter((t) => (t.sources || [t.source]).includes(name)).length;

// ───────────────────────────── Feodo Tracker ─────────────────────────────
async function refreshFeodo() {
  try {
    const r = await axios.get(URLS.feodo, { timeout: 25000 });
    const rows = Array.isArray(r.data) ? r.data : [];
    const res = ingest(
      rows.slice(0, 600).map((x) => {
        const online = String(x.status || '').toLowerCase() === 'online';
        return {
          ip: x.ip_address,
          port: x.port || undefined,
          country: x.country || undefined,
          isp: x.as_name || undefined,
          asn: x.as_number ? `AS${x.as_number}` : undefined,
          malware: x.malware || undefined,
          c2Status: online ? 'online' : 'offline',
          hostname: x.hostname || undefined,
          type: 'Botnet C2',
          score: online ? 95 : 75,
          lastSeen: toIso(x.last_online) || toIso(x.first_seen),
        };
      }),
      'Feodo Tracker'
    );
    markOk('feodo', rows.length, rows.length ? '' : 'Feed is currently empty - no active C2 servers listed');
    if (res.fresh) logEvent('ok', 'source', `Feodo Tracker: ${rows.length} C2 servers, ${res.fresh} new`);
    return { source: 'Feodo Tracker', fresh: res.fresh, total: rows.length };
  } catch (e) {
    markFail('feodo', e);
    return { source: 'Feodo Tracker', error: errMsg(e) };
  }
}

// ──────────────────────────────── CISA KEV ───────────────────────────────
let kev = { items: [], meta: null };
async function refreshKev() {
  try {
    const r = await axios.get(URLS.kev, { timeout: 40000 });
    const list = ((r.data && r.data.vulnerabilities) || [])
      .map((v) => ({
        cve: v.cveID,
        vendor: v.vendorProject,
        product: v.product,
        name: v.vulnerabilityName,
        added: v.dateAdded,
        due: v.dueDate,
        description: v.shortDescription,
        action: v.requiredAction,
        ransomware: String(v.knownRansomwareCampaignUse || '').toLowerCase() === 'known',
        cwes: v.cwes || [],
      }))
      .sort((a, b) => String(b.added).localeCompare(String(a.added)));
    const cut = new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10);
    const vendors = {};
    for (const v of list) vendors[v.vendor] = (vendors[v.vendor] || 0) + 1;
    kev = {
      items: list,
      meta: {
        total: list.length,
        version: r.data.catalogVersion || '',
        released: r.data.dateReleased || '',
        added30d: list.filter((v) => v.added >= cut).length,
        ransomware: list.filter((v) => v.ransomware).length,
        topVendors: Object.entries(vendors).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, count]) => ({ name, count })),
      },
    };
    markOk('kev', list.length);
    return { source: 'CISA KEV', total: list.length };
  } catch (e) {
    markFail('kev', e);
    return { source: 'CISA KEV', error: errMsg(e) };
  }
}

// ───────────────────────────── AlienVault OTX ────────────────────────────
let pulseCache = { at: 0, items: [] };
async function getPulses(force) {
  if (!KEYS.otx) throw userError('AlienVault OTX key not configured', 503);
  if (!force && pulseCache.items.length && Date.now() - pulseCache.at < 30 * 60e3) return pulseCache.items;
  try {
    const r = await axios.get(`${URLS.otx}/pulses/subscribed`, { params: { limit: 20, page: 1 }, headers: { 'X-OTX-API-KEY': KEYS.otx }, timeout: 30000 });
    const items = ((r.data && r.data.results) || []).map((p) => ({
      id: p.id,
      name: p.name,
      description: String(p.description || '').slice(0, 320),
      author: p.author_name,
      created: p.created,
      modified: p.modified,
      tags: (p.tags || []).slice(0, 6),
      countries: (p.targeted_countries || []).slice(0, 5),
      malware: (p.malware_families || []).slice(0, 4).map((m) => (typeof m === 'string' ? m : m.display_name || m.id)),
      attackIds: (p.attack_ids || []).slice(0, 5).map((a) => (typeof a === 'string' ? a : a.id || a.display_name)),
      adversary: p.adversary || '',
      indicators: Array.isArray(p.indicators) ? p.indicators.length : p.indicator_count || 0,
      tlp: p.tlp || p.TLP || 'white',
    }));
    pulseCache = { at: Date.now(), items };
    markOk('otx', items.length);
    return items;
  } catch (e) {
    markFail('otx', e);
    if (pulseCache.items.length) return pulseCache.items;
    throw e;
  }
}

// ───────────────────────────── geolocation ───────────────────────────────
const GEO_FIELDS = 'status,message,query,country,countryCode,city,lat,lon,isp,org,as';
let geoBusy = false;
let geoPausedUntil = 0;
async function geoTick() {
  if (geoBusy || !geoQueue.size || Date.now() < geoPausedUntil) return;
  geoBusy = true;
  const batch = [...geoQueue].slice(0, 100);
  try {
    const r = await axios.post(`${URLS.geo}/batch?fields=${GEO_FIELDS}`, batch, { timeout: 15000 });
    const upd = [];
    for (const g of Array.isArray(r.data) ? r.data : []) {
      const t = threats.get(g.query);
      if (!t) continue;
      t.geoTried = true;
      if (g.status === 'success') {
        t.countryName = g.country;
        if (!t.country) t.country = g.countryCode;
        t.city = g.city;
        t.lat = g.lat;
        t.lon = g.lon;
        if (!t.isp) t.isp = g.isp || g.org;
        if (!t.asn && g.as) t.asn = String(g.as).split(' ')[0];
      }
      upd.push(t);
    }
    batch.forEach((ip) => {
      geoQueue.delete(ip);
      const t = threats.get(ip);
      if (t && !t.geoTried) {
        t.geoTried = true;
        upd.push(t);
      }
    });
    persistThreats(upd);
    markOk('geo', [...threats.values()].filter((t) => t.lat != null).length);
    notifyChanged();
  } catch (e) {
    geoPausedUntil = Date.now() + 2 * 60e3;
    markFail('geo', e);
  } finally {
    geoBusy = false;
  }
}
async function geoOne(ip) {
  const r = await axios.get(`${URLS.geo}/json/${encodeURIComponent(ip)}?fields=${GEO_FIELDS}`, { timeout: 10000 });
  if (!r.data || r.data.status !== 'success') throw userError((r.data && r.data.message) || 'No geolocation data');
  const g = r.data;
  return { country: g.countryCode, countryName: g.country, city: g.city, lat: g.lat, lon: g.lon, isp: g.isp, org: g.org, asn: g.as };
}

// ─────────────────────────────── VirusTotal ──────────────────────────────
async function vtIp(ip) {
  if (!KEYS.vt) throw userError('VirusTotal key not configured');
  try {
    const r = await axios.get(`${URLS.vt}/ip_addresses/${encodeURIComponent(ip)}`, { headers: { 'x-apikey': KEYS.vt }, timeout: 20000 });
    const a = (r.data && r.data.data && r.data.data.attributes) || {};
    const st = a.last_analysis_stats || {};
    const flagged = Object.entries(a.last_analysis_results || {})
      .filter(([, v]) => v && (v.category === 'malicious' || v.category === 'suspicious'))
      .slice(0, 14)
      .map(([engine, v]) => ({ engine, result: v.result || v.category }));
    markOk('virustotal');
    return {
      malicious: st.malicious || 0,
      suspicious: st.suspicious || 0,
      harmless: st.harmless || 0,
      undetected: st.undetected || 0,
      total: Object.values(st).reduce((x, y) => x + (Number(y) || 0), 0),
      reputation: a.reputation != null ? a.reputation : null,
      asOwner: a.as_owner || '',
      asn: a.asn ? `AS${a.asn}` : '',
      network: a.network || '',
      country: a.country || '',
      tags: (a.tags || []).slice(0, 6),
      flagged,
    };
  } catch (e) {
    markFail('virustotal', e);
    throw e;
  }
}

// ──────────────────────────────── lookups ────────────────────────────────
const lookupCache = new Map();
async function lookupIp(ip) {
  const hit = lookupCache.get(ip);
  if (hit && Date.now() - hit.at < 30 * 60e3) return { ...hit.data, cached: true, tracked: threats.has(ip) };
  const [abuse, vt, geo] = await Promise.allSettled([abuseCheck(ip, true), vtIp(ip), geoOne(ip)]);
  const val = (p) => (p.status === 'fulfilled' ? p.value : null);
  const why = (p) => (p.status === 'rejected' ? errMsg(p.reason) : null);
  const a = val(abuse);
  const v = val(vt);
  let verdict = 'unknown';
  if (a || v) {
    const score = a ? a.score : 0;
    const mal = v ? v.malicious : 0;
    const sus = v ? v.suspicious : 0;
    verdict = score >= 50 || mal >= 3 ? 'malicious' : score >= 15 || mal >= 1 || sus >= 1 ? 'suspicious' : 'clean';
  }
  const data = { ip, verdict, abuse: a, vt: v, geo: val(geo), errors: { abuse: why(abuse), vt: why(vt), geo: why(geo) }, checkedAt: nowIso() };
  if (a || v) lookupCache.set(ip, { at: Date.now(), data });
  if (lookupCache.size > 300) lookupCache.delete(lookupCache.keys().next().value);
  logEvent(verdict === 'malicious' ? 'critical' : verdict === 'suspicious' ? 'warn' : 'info', 'lookup', `Lookup ${ip}: ${verdict}${a ? `, abuse score ${a.score}` : ''}${v ? `, ${v.malicious}/${v.total} engines` : ''}`, { ip, country: (a && a.country) || '' });
  return { ...data, cached: false, tracked: threats.has(ip) };
}

function vcard(entity) {
  const out = {};
  const rows = (entity && entity.vcardArray && entity.vcardArray[1]) || [];
  for (const row of rows) {
    const [k, , , v] = row;
    if (k === 'fn') out.name = v;
    if (k === 'org') out.org = Array.isArray(v) ? v.join(' ') : v;
    if (k === 'email') out.email = v;
    if (k === 'tel') out.phone = String(v).replace(/^tel:/, '');
    if (k === 'adr') {
      const label = row[1] && row[1].label;
      out.address = label ? String(label).replace(/\n/g, ', ') : Array.isArray(v) ? v.filter(Boolean).join(', ') : '';
    }
  }
  return out;
}
function flattenEntities(list, depth = 0) {
  const out = [];
  for (const e of list || []) {
    out.push({ handle: e.handle || '', roles: e.roles || [], ...vcard(e) });
    if (depth < 1) out.push(...flattenEntities(e.entities, depth + 1));
  }
  return out;
}
async function rdapLookup(target) {
  const isIp = net.isIP(target) > 0;
  if (!isIp && !DOMAIN_RE.test(target)) throw userError('Enter a valid IP address or domain name');
  try {
    const r = await axios.get(`${URLS.rdap}/${isIp ? 'ip' : 'domain'}/${encodeURIComponent(target.toLowerCase())}`, {
      timeout: 20000,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    const d = r.data || {};
    const ev = {};
    for (const e of d.events || []) ev[e.eventAction] = e.eventDate;
    const entities = flattenEntities(d.entities).filter((e) => e.name || e.org || e.email).slice(0, 8);
    const registrar = entities.find((e) => e.roles.includes('registrar'));
    markOk('rdap');
    return {
      target,
      kind: isIp ? 'ip' : 'domain',
      handle: d.handle || '',
      name: d.name || d.ldhName || '',
      type: d.type || '',
      country: d.country || '',
      range: d.startAddress ? `${d.startAddress} - ${d.endAddress}` : '',
      cidr: (d.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`).join(', '),
      parentHandle: d.parentHandle || '',
      status: (d.status || []).slice(0, 6),
      registered: ev.registration || '',
      updated: ev['last changed'] || '',
      expires: ev.expiration || '',
      registrar: registrar ? registrar.name || registrar.org : '',
      nameservers: (d.nameservers || []).map((n) => n.ldhName).filter(Boolean).slice(0, 8),
      dnssec: d.secureDNS ? !!d.secureDNS.delegationSigned : null,
      port43: d.port43 || '',
      entities,
    };
  } catch (e) {
    if (e.userMessage) throw e;
    if (e.response && e.response.status === 404) throw userError('No registration record found for that target', 404);
    markFail('rdap', e);
    throw e;
  }
}

// ──────────────────────────────── statistics ─────────────────────────────
function computeStats() {
  const list = [...threats.values()];
  const now = Date.now();
  const tally = (pick) => {
    const m = {};
    for (const t of list) for (const k of [].concat(pick(t) || 'Unknown')) m[k] = (m[k] || 0) + 1;
    return Object.entries(m).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
  };
  const hours = Array.from({ length: 24 }, (_, i) => ({ hoursAgo: 23 - i, count: 0 }));
  const names = {};
  let new24h = 0;
  let reports = 0;
  let geolocated = 0;
  for (const t of list) {
    const age = (now - Date.parse(t.lastSeen)) / 3600e3;
    if (age >= 0 && age < 24) hours[23 - Math.floor(age)].count++;
    if (now - Date.parse(t.firstSeen) < 864e5) new24h++;
    reports += t.totalReports || 0;
    if (t.lat != null) geolocated++;
    if (t.country && t.countryName) names[t.country] = t.countryName;
  }
  const sev = (s) => list.filter((t) => t.severity === s).length;
  return {
    total: list.length,
    active: list.filter((t) => t.status === 'Active').length,
    blocked: list.filter((t) => t.status === 'Blocked').length,
    critical: sev('Critical'),
    high: sev('High'),
    medium: sev('Medium'),
    low: sev('Low'),
    new24h,
    reports,
    geolocated,
    classified: list.filter((t) => t.type && t.type !== 'Unclassified').length,
    countries: new Set(list.map((t) => t.country).filter(Boolean)).size,
    openAlerts: alerts.filter((a) => !a.ack).length,
    bySeverity: ['Critical', 'High', 'Medium', 'Low'].map((name) => ({ name, count: sev(name) })),
    byType: tally((t) => t.type),
    byCountry: tally((t) => t.country).slice(0, 12).map((c) => ({ ...c, label: names[c.name] || c.name })),
    bySource: tally((t) => t.sources || [t.source]),
    byIsp: tally((t) => t.isp).filter((x) => x.name !== 'Unknown').slice(0, 8),
    activity24h: hours,
    kev: kev.meta,
    updatedAt: nowIso(),
  };
}

function healthPayload() {
  checkBudget(CHECK_DAILY_CAP);
  return {
    ok: true,
    version: '4.0',
    uptimeSec: Math.round((Date.now() - startedAt) / 1000),
    storage: storageName,
    threats: threats.size,
    autoBlockScore: AUTO_BLOCK_SCORE,
    quota: {
      abuseChecksToday: state.abuseChecks || 0,
      abuseCheckBudget: CHECK_DAILY_CAP,
      abuseRemaining: state.abuseRemaining != null ? state.abuseRemaining : null,
      blacklistLastPull: state.blacklistAt ? new Date(state.blacklistAt).toISOString() : null,
      blacklistNextPull: state.blacklistAt ? new Date(Math.max(state.blacklistAt + BLACKLIST_EVERY_MS, state.blacklistBlockedUntil || 0)).toISOString() : null,
      pendingClassification: [...threats.values()].filter((t) => !t.enriched && (t.sources || []).includes('AbuseIPDB')).length,
    },
    sources: Object.entries(sources).map(([id, s]) => ({ id, ...s })),
  };
}

// ──────────────────────────────── HTTP API ───────────────────────────────
app.use(cors({ origin: true }));
app.use(express.json({ limit: '100kb' }));
const wrap = (fn) => (req, res) =>
  Promise.resolve(fn(req, res)).catch((e) => {
    const status = e.status || (e.response && e.response.status === 429 ? 429 : 502);
    res.status(status).json({ error: errMsg(e) });
  });
const hits = [];
const limited = (req, res, next) => {
  const now = Date.now();
  while (hits.length && now - hits[0] > 60e3) hits.shift();
  if (hits.length >= 40) return res.status(429).json({ error: 'Too many lookups - wait a minute' });
  hits.push(now);
  next();
};
const needIp = (v) => {
  const ip = String(v || '').trim();
  if (!net.isIP(ip)) throw userError('Enter a valid IPv4 or IPv6 address');
  if (isPrivateIp(ip)) throw userError('That is a private or reserved address - reputation feeds only cover public IPs');
  return ip;
};

app.get('/api/health', (req, res) => res.json(healthPayload()));
app.get('/api/stats', (req, res) => res.json(computeStats()));
app.get('/api/log', (req, res) => res.json(events));
app.get('/api/alerts', (req, res) => res.json(alerts));
app.post('/api/alerts/ack', (req, res) => {
  const id = req.body && req.body.id;
  for (const a of alerts) {
    if (!a.ack && (!id || a.id === id)) {
      a.ack = true;
      persistAlert(a, false);
    }
  }
  if (!id && mongo) mongo.alerts.updateMany({}, { $set: { ack: true } }).catch(mongoWarn);
  notifyChanged();
  res.json({ ok: true });
});

app.get('/api/threats', (req, res) => {
  const list = [...threats.values()].sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen));
  res.json(list);
});
const setStatus = (status) =>
  wrap((req, res) => {
    const t = threats.get(String(req.params.ip));
    if (!t) throw userError('Indicator not found', 404);
    t.status = status;
    if (status === 'Blocked') {
      t.blockedAt = nowIso();
      t.blockedBy = 'analyst';
    } else {
      delete t.blockedAt;
      delete t.blockedBy;
    }
    persistThreats([t]);
    logEvent('ok', 'block', `${t.ip} ${status === 'Blocked' ? 'added to' : 'removed from'} the local blocklist`, { ip: t.ip, country: t.country || '' });
    notifyChanged();
    res.json(t);
  });
app.post('/api/threats/:ip/block', setStatus('Blocked'));
app.post('/api/threats/:ip/unblock', setStatus('Active'));
app.delete('/api/threats/:ip', wrap((req, res) => {
  if (!threats.has(req.params.ip)) throw userError('Indicator not found', 404);
  removeThreats([req.params.ip]);
  notifyChanged();
  res.json({ ok: true });
}));

app.post('/api/lookup', limited, wrap(async (req, res) => res.json(await lookupIp(needIp(req.body && req.body.ip)))));
app.post('/api/lookup/track', wrap(async (req, res) => {
  const ip = needIp(req.body && req.body.ip);
  const d = await lookupIp(ip);
  if (!d.abuse && !d.vt) throw userError('No reputation data available to track this address', 502);
  const a = d.abuse || {};
  const g = d.geo || {};
  const score = Math.max(a.score || 0, d.vt ? Math.min(100, d.vt.malicious * 12) : 0);
  ingest([{ ...a, ...g, ip, score, enriched: !!d.abuse, geoTried: !!d.geo, pinned: true, type: a.type || (d.vt && d.vt.malicious ? 'Malicious Host' : 'Unclassified') }], 'Manual Lookup');
  res.json(threats.get(ip));
}));

app.post('/api/bulk', limited, wrap(async (req, res) => {
  const raw = Array.isArray(req.body && req.body.ips) ? req.body.ips : [];
  const ips = [...new Set(raw.map((x) => String(x).trim()).filter(Boolean))].slice(0, BULK_MAX);
  if (!ips.length) throw userError('Provide at least one IP address');
  if (!KEYS.abuse) throw userError('AbuseIPDB key not configured', 503);
  const geo = {};
  const valid = ips.filter((ip) => net.isIP(ip) && !isPrivateIp(ip));
  if (valid.length) {
    try {
      const r = await axios.post(`${URLS.geo}/batch?fields=${GEO_FIELDS}`, valid, { timeout: 15000 });
      for (const g of r.data || []) if (g.status === 'success') geo[g.query] = g;
    } catch (_) { /* geo is optional here */ }
  }
  const rows = [];
  for (const ip of ips) {
    if (!net.isIP(ip)) { rows.push({ ip, error: 'Not a valid IP address' }); continue; }
    if (isPrivateIp(ip)) { rows.push({ ip, error: 'Private / reserved address' }); continue; }
    try {
      const a = await abuseCheck(ip, false);
      const g = geo[ip] || {};
      rows.push({ ip, score: a.score, severity: severityOf(a.score), verdict: a.score >= 50 ? 'malicious' : a.score >= 15 ? 'suspicious' : 'clean', country: a.country || g.countryCode || '', countryName: g.country || '', city: g.city || '', isp: a.isp || g.isp || '', usageType: a.usageType || '', totalReports: a.totalReports, lastSeen: a.lastSeen || null, tracked: threats.has(ip) });
    } catch (e) {
      rows.push({ ip, error: errMsg(e) });
      if (e.status === 429 || (e.response && e.response.status === 429)) {
        ips.slice(rows.length).forEach((rest) => rows.push({ ip: rest, error: 'Skipped - rate limit reached' }));
        break;
      }
    }
    await sleep(250);
  }
  logEvent('info', 'lookup', `Bulk scan of ${ips.length} addresses: ${rows.filter((r) => r.verdict === 'malicious').length} malicious`);
  res.json(rows);
}));

app.get('/api/whois/:target', limited, wrap(async (req, res) => res.json(await rdapLookup(String(req.params.target).trim()))));
app.get('/api/pulses', wrap(async (req, res) => res.json(await getPulses(req.query.force === '1'))));
app.get('/api/kev', (req, res) => {
  const q = String(req.query.q || '').toLowerCase().trim();
  let list = kev.items;
  if (req.query.ransomware === '1') list = list.filter((v) => v.ransomware);
  if (q) list = list.filter((v) => `${v.cve} ${v.vendor} ${v.product} ${v.name}`.toLowerCase().includes(q));
  res.json({ meta: kev.meta, matched: list.length, items: list.slice(0, 250) });
});

let refreshing = false;
app.post('/api/refresh', wrap(async (req, res) => {
  if (refreshing) throw userError('A refresh is already running', 409);
  refreshing = true;
  try {
    const results = await Promise.all([refreshFeodo(), refreshKev(), refreshBlacklist()]);
    enrichTick(4);
    notifyChanged();
    res.json({ results });
  } finally {
    refreshing = false;
  }
}));

const csvCell = (v) => {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // neutralise spreadsheet formulas
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
app.get('/api/export/threats.csv', (req, res) => {
  const cols = ['ip', 'type', 'severity', 'score', 'status', 'country', 'countryName', 'city', 'isp', 'asn', 'totalReports', 'malware', 'port', 'source', 'firstSeen', 'lastSeen'];
  const rows = [...threats.values()].sort((a, b) => b.score - a.score).map((t) => cols.map((c) => csvCell(t[c])).join(','));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="cti-indicators-${utcDay()}.csv"`);
  res.send([cols.join(','), ...rows].join('\n'));
});
app.get('/api/export/blocklist.txt', (req, res) => {
  const ips = [...threats.values()].filter((t) => t.status === 'Blocked').map((t) => t.ip);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="blocklist-${utcDay()}.txt"`);
  res.send([`# CTI Dashboard Pro blocklist - ${nowIso()} - ${ips.length} addresses`, ...ips].join('\n') + '\n');
});

// ──────────────────────────────── PDF report ─────────────────────────────
function buildReport(doc) {
  const s = computeStats();
  const C = { ink: '#16202c', mute: '#5b6b7d', line: '#d7dee6', accent: '#0f6fc6', Critical: '#c62828', High: '#d9730d', Medium: '#a8870a', Low: '#2e7d32', band: '#f3f6f9' };
  const L = doc.page.margins.left;
  const W = doc.page.width - L - doc.page.margins.right;
  const bottom = () => doc.page.height - doc.page.margins.bottom;
  const room = (h) => { if (doc.y + h > bottom()) doc.addPage(); };
  const heading = (title) => {
    room(60);
    doc.moveDown(0.9);
    doc.font('Helvetica-Bold').fontSize(13).fillColor(C.ink).text(title, L, doc.y);
    doc.moveTo(L, doc.y + 3).lineTo(L + W, doc.y + 3).lineWidth(1).strokeColor(C.accent).stroke();
    doc.moveDown(0.7);
  };
  const table = (cols, rows, empty) => {
    const h = 17;
    const head = () => {
      room(h * 2);
      const y = doc.y;
      doc.rect(L, y, W, h).fill(C.ink);
      let x = L;
      cols.forEach((c) => {
        doc.font('Helvetica-Bold').fontSize(8).fillColor('#ffffff').text(c.label, x + 5, y + 5, { width: c.w - 8, lineBreak: false });
        x += c.w;
      });
      doc.y = y + h;
    };
    head();
    if (!rows.length) {
      doc.font('Helvetica-Oblique').fontSize(9).fillColor(C.mute).text(empty || 'No data yet.', L + 5, doc.y + 6);
      doc.moveDown(0.5);
      return;
    }
    rows.forEach((r, i) => {
      if (doc.y + h > bottom()) { doc.addPage(); head(); }
      const y = doc.y;
      if (i % 2) doc.rect(L, y, W, h).fill(C.band);
      let x = L;
      cols.forEach((c) => {
        const v = r[c.key] == null || r[c.key] === '' ? '-' : String(r[c.key]);
        doc.font(c.mono ? 'Courier' : c.bold ? 'Helvetica-Bold' : 'Helvetica').fontSize(8).fillColor(c.color ? c.color(r) : C.ink)
          .text(v, x + 5, y + 5, { width: c.w - 8, height: 9, lineBreak: false, ellipsis: true });
        x += c.w;
      });
      doc.y = y + h;
    });
    doc.x = L;
  };

  // cover band
  doc.rect(0, 0, doc.page.width, 118).fill(C.ink);
  doc.font('Helvetica-Bold').fontSize(22).fillColor('#ffffff').text('Cyber Threat Intelligence Report', L, 38);
  doc.font('Helvetica').fontSize(10).fillColor('#b8c4d1').text(`Generated ${new Date().toUTCString()}  |  CTI Dashboard Pro`, L, 70);
  doc.fontSize(9).text(`Sources: ${Object.values(sources).filter((x) => x.lastOk).map((x) => x.name).join(', ') || 'none reachable yet'}`, L, 86, { width: W });
  doc.y = 138;

  // KPI tiles
  const tiles = [
    ['Indicators tracked', s.total, C.ink], ['Critical', s.critical, C.Critical], ['New in 24h', s.new24h, C.accent],
    ['Blocked', s.blocked, C.Low], ['Countries', s.countries, C.ink], ['KEV entries', s.kev ? s.kev.total : 0, C.High],
  ];
  const tw = (W - 5 * 8) / 6;
  const ty = doc.y;
  tiles.forEach(([label, value, color], i) => {
    const x = L + i * (tw + 8);
    doc.roundedRect(x, ty, tw, 52, 4).lineWidth(0.8).strokeColor(C.line).stroke();
    doc.font('Helvetica-Bold').fontSize(17).fillColor(color).text(Number(value).toLocaleString('en-US'), x, ty + 10, { width: tw, align: 'center', lineBreak: false });
    doc.font('Helvetica').fontSize(7.5).fillColor(C.mute).text(label, x, ty + 34, { width: tw, align: 'center', lineBreak: false });
  });
  doc.y = ty + 62;
  doc.x = L;

  heading('Executive summary');
  const topType = s.byType.find((t) => t.name !== 'Unclassified');
  const topCountry = s.byCountry[0];
  const lines = [
    `${s.total.toLocaleString('en-US')} malicious-infrastructure indicators are being tracked, of which ${s.critical} are rated critical and ${s.blocked} have been added to the local blocklist.`,
    topType ? `The most common classified activity is ${topType.name} (${topType.count} hosts).` : 'Hosts are still being classified against AbuseIPDB report categories.',
    topCountry ? `${topCountry.label} hosts the largest share of listed infrastructure (${topCountry.count} hosts, ${s.total ? Math.round((topCountry.count / s.total) * 100) : 0}%). Hosting country reflects where a server sits, not who operates it.` : '',
    s.kev ? `CISA's Known Exploited Vulnerabilities catalog lists ${s.kev.total.toLocaleString('en-US')} CVEs; ${s.kev.added30d} were added in the last 30 days and ${s.kev.ransomware} are linked to ransomware campaigns.` : '',
  ].filter(Boolean);
  doc.font('Helvetica').fontSize(10).fillColor(C.ink);
  lines.forEach((t) => doc.text(`-  ${t}`, L, doc.y, { width: W, lineGap: 2 }).moveDown(0.25));

  heading('Severity and activity breakdown');
  const half = (W - 16) / 2;
  const y0 = doc.y;
  const bars = (title, data, x, colorOf) => {
    doc.font('Helvetica-Bold').fontSize(9).fillColor(C.mute).text(title, x, y0, { width: half, lineBreak: false });
    const max = Math.max(1, ...data.map((d) => d.count));
    data.forEach((d, i) => {
      const y = y0 + 16 + i * 15;
      doc.font('Helvetica').fontSize(8).fillColor(C.ink).text(d.label || d.name, x, y + 1, { width: 92, lineBreak: false, ellipsis: true });
      doc.rect(x + 96, y, Math.max(1.5, ((half - 96 - 34) * d.count) / max), 9).fill(colorOf(d));
      doc.font('Helvetica-Bold').fontSize(8).fillColor(C.ink).text(String(d.count), x + half - 30, y + 1, { width: 30, align: 'right', lineBreak: false });
    });
    return y0 + 16 + data.length * 15;
  };
  const yA = bars('BY SEVERITY', s.bySeverity, L, (d) => C[d.name]);
  const yB = bars('BY ACTIVITY TYPE', s.byType.slice(0, 7), L + half + 16, () => C.accent);
  doc.y = Math.max(yA, yB) + 4;
  doc.x = L;

  heading('Top hosting countries');
  table(
    [{ key: 'label', label: 'Country', w: W * 0.4 }, { key: 'name', label: 'Code', w: W * 0.15 }, { key: 'count', label: 'Hosts', w: W * 0.2, bold: true }, { key: 'share', label: 'Share', w: W * 0.25 }],
    s.byCountry.slice(0, 10).map((c) => ({ ...c, share: `${s.total ? ((c.count / s.total) * 100).toFixed(1) : 0}%` })),
    'No geolocated indicators yet.'
  );

  heading('Highest-risk indicators');
  const top = [...threats.values()].sort((a, b) => b.score - a.score || (b.totalReports || 0) - (a.totalReports || 0)).slice(0, 30);
  table(
    [
      { key: 'ip', label: 'IP address', w: W * 0.2, mono: true }, { key: 'type', label: 'Activity', w: W * 0.17 },
      { key: 'severity', label: 'Severity', w: W * 0.1, bold: true, color: (r) => C[r.severity] || C.ink }, { key: 'score', label: 'Score', w: W * 0.07 },
      { key: 'country', label: 'CC', w: W * 0.06 }, { key: 'isp', label: 'Network / ISP', w: W * 0.22 },
      { key: 'source', label: 'Source', w: W * 0.11 }, { key: 'status', label: 'Status', w: W * 0.07 },
    ],
    top,
    'No indicators ingested yet - check the Sources page of the dashboard.'
  );

  heading('Recently added exploited vulnerabilities (CISA KEV)');
  table(
    [
      { key: 'cve', label: 'CVE', w: W * 0.16, mono: true }, { key: 'vendor', label: 'Vendor', w: W * 0.14 }, { key: 'product', label: 'Product', w: W * 0.18 },
      { key: 'name', label: 'Vulnerability', w: W * 0.28 }, { key: 'added', label: 'Added', w: W * 0.1 }, { key: 'rw', label: 'Ransomware', w: W * 0.14, bold: true, color: (r) => (r.ransomware ? C.Critical : C.mute) },
    ],
    kev.items.slice(0, 15).map((v) => ({ ...v, rw: v.ransomware ? 'Known' : '-' })),
    'KEV catalog not loaded.'
  );

  heading('Recent alerts');
  table(
    [{ key: 'when', label: 'Time (UTC)', w: W * 0.2 }, { key: 'severity', label: 'Severity', w: W * 0.1, bold: true, color: (r) => C[r.severity] || C.ink }, { key: 'message', label: 'Alert', w: W * 0.7 }],
    alerts.slice(0, 12).map((a) => ({ ...a, when: a.ts.slice(0, 16).replace('T', ' ') })),
    'No alerts raised.'
  );

  heading('Method and data sources');
  doc.font('Helvetica').fontSize(9).fillColor(C.ink);
  [
    'Risk score: AbuseIPDB abuse-confidence score (0-100) for reputation-listed hosts; Feodo Tracker C2 servers are scored 95 while online and 75 once offline.',
    'Severity bands: Critical 90-100, High 70-89, Medium 40-69, Low below 40.',
    'Activity type is derived from the report categories returned by AbuseIPDB for each host over the last 30 days.',
    '"Blocked" means the address is on this dashboard\'s exportable blocklist; it does not change any firewall by itself.',
    ...Object.values(sources).map((x) => `${x.name}: ${x.role}${x.lastOk ? ` - last successful sync ${x.lastOk.slice(0, 16).replace('T', ' ')} UTC` : x.configured ? ' - not synced yet' : ' - API key not configured'}.`),
  ].forEach((t) => doc.text(`-  ${t}`, L, doc.y, { width: W, lineGap: 1.5 }).moveDown(0.2));

  // footers
  const range = doc.bufferedPageRange();
  for (let i = 0; i < range.count; i++) {
    doc.switchToPage(range.start + i);
    const keep = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    doc.font('Helvetica').fontSize(8).fillColor(C.mute).text(`CTI Dashboard Pro  |  ${utcDay()}  |  Page ${i + 1} of ${range.count}`, L, doc.page.height - 30, { width: W, align: 'center', lineBreak: false });
    doc.page.margins.bottom = keep;
  }
}
app.get('/api/report.pdf', (req, res) => {
  const doc = new PDFDocument({ size: 'A4', margin: 46, bufferPages: true, info: { Title: 'Cyber Threat Intelligence Report', Author: 'CTI Dashboard Pro' } });
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="CTI-Report-${utcDay()}.pdf"`);
  doc.pipe(res);
  try {
    buildReport(doc);
  } catch (e) {
    console.warn('  ! report error:', e.message);
  }
  doc.end();
  logEvent('info', 'system', 'PDF report generated');
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Unknown endpoint' }));

// ──────────────────────────────── sockets ────────────────────────────────
io.on('connection', (socket) => {
  socket.emit('hello', { ts: nowIso() });
});

// ───────────────────────────────── start ─────────────────────────────────
async function main() {
  await initStorage();
  for (const t of threats.values()) if (t.lat == null && !t.geoTried) geoQueue.add(t.ip);
  for (const [id, name] of [['abuseipdb', 'AbuseIPDB'], ['feodo', 'Feodo Tracker']]) sources[id].items = countBySource(name);

  server.on('error', (e) => {
    console.error(e.code === 'EADDRINUSE' ? `\n  Port ${PORT} is already in use. Stop the old backend first (or run: fuser -k ${PORT}/tcp)\n` : e);
    process.exit(1);
  });
  server.listen(PORT, HOST, () => {
    const mark = (ok) => (ok ? 'ready  ' : 'no key ');
    console.log(`\n  CTI Dashboard Pro backend  http://${HOST}:${PORT}`);
    console.log(`  storage      ${storageName} (${threats.size} indicators loaded)`);
    console.log(`  AbuseIPDB    ${mark(KEYS.abuse)}  AlienVault OTX  ${mark(KEYS.otx)}  VirusTotal  ${mark(KEYS.vt)}`);
    console.log('  keyless      Feodo Tracker, CISA KEV, ip-api.com, RDAP\n');
    logEvent('ok', 'system', `Backend started - storage: ${storageName}, ${threats.size} indicators loaded`);

    (async () => {
      await Promise.all([refreshFeodo(), refreshKev(), refreshBlacklist()]);
      await enrichTick(30); // classify a first batch right away
    })();
    setInterval(refreshFeodo, 30 * 60e3);
    setInterval(refreshKev, 12 * 3600e3);
    setInterval(refreshBlacklist, 30 * 60e3); // only fires a request when the 6h window has passed
    setInterval(() => enrichTick(5), 5 * 60e3);
    setInterval(geoTick, 5000);
    setTimeout(geoTick, 1500);
  });
}
process.on('unhandledRejection', (e) => console.warn('  ! unhandled:', e && e.message ? e.message : e));
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    if (!mongo) {
      writeJson(FILES.threats, [...threats.values()]);
      writeJson(FILES.alerts, alerts);
    }
    saveState();
    process.exit(0);
  });
}
main();
