import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import world from 'world-atlas/countries-110m.json';
import {
  Activity, AlertTriangle, Ban, Bell, Bug, Check, ChevronLeft, ChevronRight, Crosshair, Download, ExternalLink,
  FileText, Globe, LayoutDashboard, Pause, Play, Plug, Radio, RefreshCw, Rss, Search, ShieldAlert, ShieldCheck, Trash2, X,
} from 'lucide-react';

// ───────────────────────────── shared helpers ─────────────────────────────
const socket = io({ transports: ['websocket', 'polling'] });

async function api(path, options = {}) {
  const res = await fetch('/api' + path, {
    method: options.method || 'GET',
    headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (HTTP ${res.status})`);
  return data;
}

const SEV = { Critical: '#ff5c5c', High: '#ff9f43', Medium: '#f5d04e', Low: '#3ddc97' };
const TYPE_COLORS = {
  'Botnet C2': '#ff5c5c', 'SSH Brute-Force': '#3ea6ff', 'Brute-Force': '#6c8cff', 'Port Scan': '#2dd4bf',
  'Web App Attack': '#ff9f43', Phishing: '#f472b6', DDoS: '#c084fc', 'SQL Injection': '#f5d04e', Spam: '#a3e635',
  'Bad Web Bot': '#fb923c', Hacking: '#38bdf8', 'Exploited Host': '#f87171', 'IoT Targeted': '#34d399',
  'Proxy / VPN': '#94a3b8', 'Malicious Host': '#e879f9', Unclassified: '#3b4a5e', Other: '#7a879a',
};
const FALLBACK = ['#3ea6ff', '#2dd4bf', '#c084fc', '#ff9f43', '#f472b6', '#a3e635', '#f5d04e', '#fb923c'];
const typeColor = (name) => {
  if (TYPE_COLORS[name]) return TYPE_COLORS[name];
  let h = 0;
  for (const ch of String(name)) h = (h * 31 + ch.charCodeAt(0)) % 997;
  return FALLBACK[h % FALLBACK.length];
};
const typeLabel = (name) => (name === 'Unclassified' ? 'Pending classification' : name || 'Unknown');
const fmt = (n) => (n == null ? '-' : Number(n).toLocaleString('en-US'));
const ago = (iso) => {
  if (!iso) return '-';
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
};
const clock = (iso) => new Date(iso).toLocaleTimeString('en-GB');
const day = (iso) => (iso ? String(iso).slice(0, 10) : '-');
const TIP = { background: '#172130', border: '1px solid #2a394e', borderRadius: 8, color: '#e7edf5', fontSize: 12 };

function Badge({ value }) {
  return <span className={`badge ${value}`}>{value}</span>;
}
function Score({ value }) {
  const v = Number(value) || 0;
  return (
    <div className="score">
      <div className="t"><i style={{ width: `${v}%`, background: SEV[v >= 90 ? 'Critical' : v >= 70 ? 'High' : v >= 40 ? 'Medium' : 'Low'] }} /></div>
      <b>{v}</b>
    </div>
  );
}
function Panel({ title, hint, end, children, style }) {
  return (
    <section className="panel" style={style}>
      {(title || end) && (
        <div className="panel-h">
          {title && <h3>{title}</h3>}
          {hint && <span className="hint">{hint}</span>}
          {end && <div className="end">{end}</div>}
        </div>
      )}
      {children}
    </section>
  );
}
function Empty({ title, children }) {
  return (
    <div className="empty">
      <b>{title}</b>
      {children}
    </div>
  );
}
function Bars({ data, color, max }) {
  const top = max || Math.max(1, ...data.map((d) => d.count));
  return (
    <div className="bars">
      {data.map((d) => (
        <div className="bar-row" key={d.name} title={`${d.label || d.name}: ${d.count}`}>
          <span className="name">{d.label || d.name}</span>
          <div className="bar-track"><div className="bar-fill" style={{ width: `${(d.count / top) * 100}%`, background: typeof color === 'function' ? color(d) : color }} /></div>
          <span className="n">{fmt(d.count)}</span>
        </div>
      ))}
    </div>
  );
}

// ──────────────────────────────── overview ────────────────────────────────
function Overview({ stats, alerts, kev, onAck, go, select }) {
  if (!stats) return <Empty title="Loading threat data">Waiting for the backend to answer.</Empty>;
  const activity = stats.activity24h.map((h) => ({ label: h.hoursAgo === 0 ? 'now' : `-${h.hoursAgo}h`, count: h.count }));
  const types = stats.byType.slice(0, 7);
  const rest = stats.byType.slice(7).reduce((a, t) => a + t.count, 0);
  const donut = rest ? [...types, { name: 'Other', count: rest }] : types;
  const pct = (n) => (stats.total ? `${Math.round((n / stats.total) * 100)}% of tracked` : 'none yet');
  const openAlerts = alerts.filter((a) => !a.ack);
  return (
    <>
      <div className="grid kpis">
        <div className="kpi"><div className="label"><ShieldAlert size={13} /> Indicators</div><div className="value">{fmt(stats.total)}</div><div className="note">{fmt(stats.new24h)} added in the last 24 h</div></div>
        <div className="kpi"><div className="label">Critical</div><div className="value" style={{ color: SEV.Critical }}>{fmt(stats.critical)}</div><div className="note">{pct(stats.critical)}</div></div>
        <div className="kpi"><div className="label">Blocked</div><div className="value" style={{ color: SEV.Low }}>{fmt(stats.blocked)}</div><div className="note">{fmt(stats.active)} still active</div></div>
        <div className="kpi"><div className="label">Countries</div><div className="value">{fmt(stats.countries)}</div><div className="note">{fmt(stats.geolocated)} hosts geolocated</div></div>
        <div className="kpi"><div className="label">Abuse reports</div><div className="value">{fmt(stats.reports)}</div><div className="note">community reports, 30 days</div></div>
        <div className="kpi"><div className="label">Exploited CVEs</div><div className="value" style={{ color: SEV.High }}>{stats.kev ? fmt(stats.kev.total) : '-'}</div><div className="note">{stats.kev ? `${stats.kev.added30d} added in 30 days` : 'CISA KEV not loaded'}</div></div>
      </div>

      {stats.total === 0 && (
        <div className="banner">No indicators have been ingested yet. Open <a href="#sources" onClick={(e) => { e.preventDefault(); go('sources'); }}>Sources</a> to see which feeds are reachable and which API keys are missing.</div>
      )}

      <div className="grid g-21">
        <Panel title="Abuse activity, last 24 hours" hint="indicators by hour of most recent report">
          <ResponsiveContainer width="100%" height={230}>
            <AreaChart data={activity} margin={{ top: 6, right: 8, bottom: 0, left: -18 }}>
              <defs>
                <linearGradient id="act" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#3ea6ff" stopOpacity={0.45} />
                  <stop offset="100%" stopColor="#3ea6ff" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#1f2b3c" vertical={false} />
              <XAxis dataKey="label" tick={{ fill: '#5d6c80', fontSize: 11 }} tickLine={false} axisLine={{ stroke: '#1f2b3c' }} interval={2} />
              <YAxis tick={{ fill: '#5d6c80', fontSize: 11 }} tickLine={false} axisLine={false} allowDecimals={false} />
              <Tooltip contentStyle={TIP} cursor={{ stroke: '#2a394e' }} formatter={(v) => [v, 'indicators']} />
              <Area type="monotone" dataKey="count" stroke="#3ea6ff" strokeWidth={2} fill="url(#act)" />
            </AreaChart>
          </ResponsiveContainer>
        </Panel>
        <Panel title="Activity type" hint={`${fmt(stats.classified)} of ${fmt(stats.total)} classified`}>
          {donut.length ? (
            <div style={{ display: 'grid', gridTemplateColumns: '150px 1fr', gap: 12, alignItems: 'center' }}>
              <ResponsiveContainer width="100%" height={170}>
                <PieChart>
                  <Pie data={donut} dataKey="count" nameKey="name" innerRadius={46} outerRadius={72} paddingAngle={2} stroke="none">
                    {donut.map((d) => <Cell key={d.name} fill={typeColor(d.name)} />)}
                  </Pie>
                  <Tooltip contentStyle={TIP} formatter={(v, n) => [v, typeLabel(n)]} />
                </PieChart>
              </ResponsiveContainer>
              <div className="legend">
                {donut.map((d) => (
                  <div key={d.name}><i style={{ background: typeColor(d.name) }} /><span>{typeLabel(d.name)}</span><b>{d.count}</b></div>
                ))}
              </div>
            </div>
          ) : <Empty title="Nothing to chart yet" />}
        </Panel>
      </div>

      <div className="grid g-111">
        <Panel title="Top hosting countries" hint="where the listed servers sit">
          {stats.byCountry.length ? <Bars data={stats.byCountry.slice(0, 8)} color="#3ea6ff" /> : <Empty title="No geolocation yet" />}
        </Panel>
        <Panel title="Severity">
          <Bars data={stats.bySeverity} color={(d) => SEV[d.name]} max={Math.max(1, stats.total)} />
          <div className="panel-h" style={{ margin: '18px 0 10px' }}><h3>Feeds contributing</h3></div>
          {stats.bySource.length ? <Bars data={stats.bySource} color="#2dd4bf" /> : <span className="muted">No feed has delivered data yet.</span>}
        </Panel>
        <Panel title="Top networks" hint="ISP / hosting provider">
          {stats.byIsp.length ? <Bars data={stats.byIsp} color="#c084fc" /> : <Empty title="Waiting for enrichment" />}
        </Panel>
      </div>

      <div className="grid g-11">
        <Panel title="Alerts" hint={`${openAlerts.length} open`} end={openAlerts.length > 0 && <button className="btn sm" onClick={() => onAck()}><Check size={13} /> Acknowledge all</button>}>
          {alerts.length === 0 ? <Empty title="No alerts">Alerts are raised when a feed lists a new critical host.</Empty> : alerts.slice(0, 7).map((a) => (
            <div className={`alert ${a.ack ? 'ack' : ''}`} key={a.id}>
              <div className="bar" style={{ background: SEV[a.severity] }} />
              <div className="grow">
                <div>{a.message}</div>
                <div className="meta">{a.id} · {ago(a.ts)} · <a href="#ip" onClick={(e) => { e.preventDefault(); select(a.ip); }}>open indicator</a></div>
              </div>
              <Badge value={a.severity} />
            </div>
          ))}
        </Panel>
        <Panel title="Newly exploited vulnerabilities" hint="CISA KEV" end={<button className="btn sm ghost" onClick={() => go('vulns')}>View all</button>}>
          {kev.length === 0 ? <Empty title="KEV catalog not loaded" /> : kev.slice(0, 6).map((v) => (
            <div className="alert" key={v.cve}>
              <div className="bar" style={{ background: v.ransomware ? SEV.Critical : SEV.High }} />
              <div className="grow">
                <div><span className="mono">{v.cve}</span> · {v.vendor} {v.product}</div>
                <div className="meta">{v.name} · added {v.added}</div>
              </div>
              {v.ransomware && <span className="badge Critical">Ransomware</span>}
            </div>
          ))}
        </Panel>
      </div>
    </>
  );
}

// ──────────────────────────────── indicators ──────────────────────────────
const COLS = [
  { key: 'ip', label: 'Indicator' }, { key: 'type', label: 'Activity' }, { key: 'severity', label: 'Severity' },
  { key: 'score', label: 'Score' }, { key: 'totalReports', label: 'Reports' }, { key: 'country', label: 'Country' },
  { key: 'source', label: 'Source' }, { key: 'lastSeen', label: 'Last seen' }, { key: 'status', label: 'Status' },
];
const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };

function Indicators({ threats, select, setStatus }) {
  const [q, setQ] = useState('');
  const [sev, setSev] = useState('all');
  const [src, setSrc] = useState('all');
  const [st, setSt] = useState('all');
  const [sort, setSort] = useState({ key: 'lastSeen', dir: -1 });
  const [page, setPage] = useState(0);
  const PER = 25;
  const sourcesList = useMemo(() => [...new Set(threats.flatMap((t) => t.sources || [t.source]))].sort(), [threats]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const out = threats.filter((t) =>
      (sev === 'all' || t.severity === sev) && (st === 'all' || t.status === st) && (src === 'all' || (t.sources || [t.source]).includes(src)) &&
      (!needle || [t.ip, t.type, t.country, t.countryName, t.isp, t.asn, t.malware, t.city].some((v) => v && String(v).toLowerCase().includes(needle))));
    const { key, dir } = sort;
    const val = (t) => (key === 'severity' ? SEV_RANK[t.severity] || 0 : key === 'lastSeen' ? Date.parse(t.lastSeen) || 0 : t[key] ?? '');
    return out.sort((a, b) => {
      const x = val(a), y = val(b);
      return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), 'en', { numeric: true })) * dir;
    });
  }, [threats, q, sev, src, st, sort]);
  useEffect(() => setPage(0), [q, sev, src, st]);
  const pages = Math.max(1, Math.ceil(rows.length / PER));
  const cur = Math.min(page, pages - 1);
  const slice = rows.slice(cur * PER, cur * PER + PER);
  return (
    <Panel>
      <div className="row" style={{ marginBottom: 14 }}>
        <div className="search"><Search size={14} /><input className="input" placeholder="Search IP, network, country, malware" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <select className="select" value={sev} onChange={(e) => setSev(e.target.value)}><option value="all">All severities</option>{Object.keys(SEV).map((s) => <option key={s}>{s}</option>)}</select>
        <select className="select" value={src} onChange={(e) => setSrc(e.target.value)}><option value="all">All sources</option>{sourcesList.map((s) => <option key={s}>{s}</option>)}</select>
        <select className="select" value={st} onChange={(e) => setSt(e.target.value)}><option value="all">Any status</option><option>Active</option><option>Blocked</option></select>
        <span className="muted" style={{ fontSize: 12.5 }}>{fmt(rows.length)} of {fmt(threats.length)} indicators</span>
        <div className="grow" />
        <a className="btn" href="/api/export/blocklist.txt"><Ban size={14} /> Blocklist .txt</a>
        <a className="btn" href="/api/export/threats.csv"><Download size={14} /> Export CSV</a>
      </div>
      {rows.length === 0 ? <Empty title={threats.length ? 'No indicators match these filters' : 'No indicators yet'}>{threats.length ? 'Clear the search or widen the filters.' : 'Feeds are pulled on a schedule; check the Sources page.'}</Empty> : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  {COLS.map((c) => (
                    <th key={c.key} className="sortable" onClick={() => setSort((s) => ({ key: c.key, dir: s.key === c.key ? -s.dir : c.key === 'ip' || c.key === 'type' ? 1 : -1 }))}>
                      {c.label}{sort.key === c.key ? (sort.dir > 0 ? ' ↑' : ' ↓') : ''}
                    </th>
                  ))}
                  <th />
                </tr>
              </thead>
              <tbody>
                {slice.map((t) => (
                  <tr key={t.ip} className="click" onClick={() => select(t.ip)}>
                    <td><span className="mono">{t.ip}</span><div className="sub">{t.isp || t.asn || '-'}</div></td>
                    <td><span style={{ color: typeColor(t.type) }}>●</span> {typeLabel(t.type)}{t.malware && <div className="sub">{t.malware}{t.port ? ` · port ${t.port}` : ''}</div>}</td>
                    <td><Badge value={t.severity} /></td>
                    <td><Score value={t.score} /></td>
                    <td className="nowrap">{fmt(t.totalReports)}</td>
                    <td className="nowrap">{t.country || '-'}<div className="sub">{t.countryName || ''}</div></td>
                    <td className="nowrap muted">{(t.sources || [t.source]).join(', ')}</td>
                    <td className="nowrap muted" title={t.lastSeen}>{ago(t.lastSeen)}</td>
                    <td><Badge value={t.status} /></td>
                    <td className="right">
                      <button className={`btn sm ${t.status === 'Blocked' ? '' : 'danger'}`} onClick={(e) => { e.stopPropagation(); setStatus(t.ip, t.status !== 'Blocked'); }}>
                        {t.status === 'Blocked' ? 'Unblock' : 'Block'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="pager">
            <span>Page {cur + 1} of {pages}</span>
            <button className="btn sm" disabled={cur === 0} onClick={() => setPage(cur - 1)}><ChevronLeft size={14} /></button>
            <button className="btn sm" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)}><ChevronRight size={14} /></button>
          </div>
        </>
      )}
    </Panel>
  );
}

function Drawer({ t, close, setStatus, investigate, remove }) {
  if (!t) return null;
  const rows = [
    ['Activity', typeLabel(t.type)], ['Risk score', `${t.score} / 100`], ['Categories', (t.categories || []).join(', ')],
    ['Malware family', t.malware], ['C2 status', t.c2Status], ['Port', t.port], ['Country', [t.countryName, t.country && `(${t.country})`].filter(Boolean).join(' ')],
    ['City', t.city], ['Network / ISP', t.isp], ['ASN', t.asn], ['Usage type', t.usageType], ['Domain', t.domain], ['Hostname', t.hostname],
    ['Abuse reports (30 d)', t.totalReports ? fmt(t.totalReports) : ''], ['Distinct reporters', t.distinctReporters ? fmt(t.distinctReporters) : ''],
    ['Tor exit node', t.isTor ? 'Yes' : ''], ['Sources', (t.sources || [t.source]).join(', ')], ['Last seen', t.lastSeen && `${t.lastSeen.replace('T', ' ').slice(0, 16)} UTC`],
    ['First tracked', t.firstSeen && `${t.firstSeen.replace('T', ' ').slice(0, 16)} UTC`], ['Blocked', t.blockedAt && `${ago(t.blockedAt)} by ${t.blockedBy}`],
  ].filter(([, v]) => v !== undefined && v !== null && v !== '');
  return (
    <>
      <div className="scrim" onClick={close} />
      <aside className="drawer">
        <div className="row" style={{ marginBottom: 14 }}>
          <h2 className="grow">{t.ip}</h2>
          <button className="btn sm ghost" onClick={close} aria-label="Close"><X size={16} /></button>
        </div>
        <div className="row" style={{ marginBottom: 16 }}><Badge value={t.severity} /><Badge value={t.status} /><div className="grow"><Score value={t.score} /></div></div>
        <dl className="kv" style={{ marginBottom: 18 }}>
          {rows.map(([k, v]) => [<dt key={k}>{k}</dt>, <dd key={k + 'v'}>{v}</dd>])}
        </dl>
        <div className="row" style={{ marginBottom: 12 }}>
          <button className={`btn ${t.status === 'Blocked' ? 'ok' : 'danger'}`} onClick={() => setStatus(t.ip, t.status !== 'Blocked')}>
            {t.status === 'Blocked' ? <ShieldCheck size={14} /> : <Ban size={14} />} {t.status === 'Blocked' ? 'Remove from blocklist' : 'Add to blocklist'}
          </button>
          <button className="btn" onClick={() => investigate('ip', t.ip)}><Crosshair size={14} /> Reputation lookup</button>
          <button className="btn" onClick={() => investigate('whois', t.ip)}><Search size={14} /> WHOIS</button>
        </div>
        <div className="row" style={{ marginBottom: 18 }}>
          <a className="btn sm" href={`https://www.abuseipdb.com/check/${t.ip}`} target="_blank" rel="noreferrer">AbuseIPDB <ExternalLink size={12} /></a>
          <a className="btn sm" href={`https://www.virustotal.com/gui/ip-address/${t.ip}`} target="_blank" rel="noreferrer">VirusTotal <ExternalLink size={12} /></a>
          <a className="btn sm" href={`https://otx.alienvault.com/indicator/ip/${t.ip}`} target="_blank" rel="noreferrer">OTX <ExternalLink size={12} /></a>
          <div className="grow" />
          <button className="btn sm ghost" onClick={() => remove(t.ip)}><Trash2 size={13} /> Remove</button>
        </div>
        <p className="dim" style={{ fontSize: 12 }}>Blocking adds the address to this dashboard's exportable blocklist. It does not change a firewall on its own.</p>
      </aside>
    </>
  );
}

// ───────────────────────────────── live log ───────────────────────────────
function LiveLog({ events, paused, setPaused, clear }) {
  const [kind, setKind] = useState('all');
  const list = events.filter((e) => kind === 'all' || e.kind === kind);
  return (
    <Panel
      title="Event stream"
      hint={paused ? 'paused - new events are not shown' : 'newest first'}
      end={
        <>
          <select className="select" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="all">All events</option><option value="detect">Detections</option><option value="lookup">Lookups</option>
            <option value="block">Blocklist</option><option value="source">Feeds</option><option value="system">System</option>
          </select>
          <button className="btn" onClick={() => setPaused(!paused)}>{paused ? <Play size={14} /> : <Pause size={14} />} {paused ? 'Resume' : 'Pause'}</button>
          <button className="btn" onClick={clear}><Trash2 size={14} /> Clear</button>
        </>
      }
    >
      <div className="log">
        {list.length === 0 ? <Empty title="No events yet">Feed pulls, detections, lookups and blocklist changes appear here as they happen.</Empty> : list.map((e) => (
          <div className="log-row" key={e.id}>
            <span className="dim">{clock(e.ts)}</span>
            <span className={`lv ${e.level}`}>{e.kind}</span>
            <span>{e.message}</span>
            <span className="dim">{[e.country, e.score != null && `score ${e.score}`].filter(Boolean).join(' · ')}</span>
          </div>
        ))}
      </div>
    </Panel>
  );
}

// ──────────────────────────────── world map ───────────────────────────────
const MAP_W = 960;
const MAP_H = 480;
const projection = geoNaturalEarth1().fitExtent([[6, 6], [MAP_W - 6, MAP_H - 6]], { type: 'Sphere' });
const toPath = geoPath(projection);
const LAND = feature(world, world.objects.countries).features.map((f) => toPath(f)).filter(Boolean);
const SPHERE = toPath({ type: 'Sphere' });
const GRATICULE = toPath(geoGraticule10());

function ThreatMap({ threats, stats, select }) {
  const [hover, setHover] = useState(null);
  const points = useMemo(() => {
    const recent = new Set([...threats].filter((t) => t.lat != null).slice(0, 14).map((t) => t.ip));
    return threats
      .filter((t) => t.lat != null && t.lon != null)
      .slice(0, 700)
      .map((t) => {
        const xy = projection([t.lon, t.lat]);
        return xy ? { t, x: xy[0], y: xy[1], recent: recent.has(t.ip) } : null;
      })
      .filter(Boolean)
      .sort((a, b) => a.t.score - b.t.score);
  }, [threats]);
  return (
    <div className="grid g-31">
      <Panel title="Where listed infrastructure is hosted" hint={`${fmt(points.length)} hosts plotted · hover for details, click to open`}>
        <div className="map-wrap">
          <svg viewBox={`0 0 ${MAP_W} ${MAP_H}`} role="img" aria-label="World map of tracked hosts">
            <path d={SPHERE} fill="#0b111a" stroke="#1f2b3c" />
            <path d={GRATICULE} fill="none" stroke="#141d2a" strokeWidth="0.6" />
            {LAND.map((d, i) => <path key={i} d={d} fill="#18222f" stroke="#263447" strokeWidth="0.5" />)}
            {points.map(({ t, x, y, recent }) => (
              <g key={t.ip} className="pt" onMouseEnter={() => setHover(t)} onMouseLeave={() => setHover(null)} onClick={() => select(t.ip)}>
                {recent && <circle className="pt-ring" cx={x} cy={y} r="5" fill="none" stroke={SEV[t.severity]} strokeWidth="1.2" />}
                <circle cx={x} cy={y} r={t.status === 'Blocked' ? 2.6 : 3.4} fill={t.status === 'Blocked' ? '#5d6c80' : SEV[t.severity]} fillOpacity="0.85" stroke="#090d13" strokeWidth="0.6" />
              </g>
            ))}
          </svg>
          {hover && (
            <div className="map-tip">
              <div className="mono" style={{ fontSize: 14, marginBottom: 4 }}>{hover.ip}</div>
              <div>{typeLabel(hover.type)} · <span style={{ color: SEV[hover.severity] }}>{hover.severity} {hover.score}</span></div>
              <div className="muted">{[hover.city, hover.countryName || hover.country].filter(Boolean).join(', ')}</div>
              <div className="dim">{hover.isp || ''}</div>
            </div>
          )}
        </div>
        <div className="row" style={{ marginTop: 10, fontSize: 12.5 }}>
          {Object.entries(SEV).map(([k, c]) => <span key={k} className="row" style={{ gap: 6 }}><i style={{ width: 9, height: 9, borderRadius: '50%', background: c, display: 'inline-block' }} /> <span className="muted">{k}</span></span>)}
          <span className="row" style={{ gap: 6 }}><i style={{ width: 9, height: 9, borderRadius: '50%', background: '#5d6c80', display: 'inline-block' }} /> <span className="muted">Blocked</span></span>
          <div className="grow" />
          <span className="dim">Location is the hosting country of the server, not attribution of the operator.</span>
        </div>
      </Panel>
      <Panel title="By country">
        {stats && stats.byCountry.length ? <Bars data={stats.byCountry} color="#3ea6ff" /> : <Empty title="No geolocated hosts yet" />}
      </Panel>
    </div>
  );
}

// ──────────────────────────────── investigate ─────────────────────────────
function IpLookup({ seed, toast, reload }) {
  const [ip, setIp] = useState('');
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState('');
  const run = useCallback(async (value) => {
    const target = String(value || '').trim();
    if (!target) return;
    setBusy(true); setErr(''); setRes(null);
    try { setRes(await api('/lookup', { method: 'POST', body: { ip: target } })); } catch (e) { setErr(e.message); }
    setBusy(false);
  }, []);
  useEffect(() => { if (seed.tab === 'ip' && seed.value) { setIp(seed.value); run(seed.value); } }, [seed, run]);
  const track = async () => {
    try { await api('/lookup/track', { method: 'POST', body: { ip: res.ip } }); setRes({ ...res, tracked: true }); toast(`${res.ip} added to tracked indicators`, 'good'); reload(); } catch (e) { toast(e.message, 'bad'); }
  };
  const a = res && res.abuse, v = res && res.vt, g = res && res.geo;
  const words = { malicious: 'Malicious', suspicious: 'Suspicious', clean: 'No significant abuse found', unknown: 'No verdict - no reputation source answered' };
  return (
    <>
      <Panel title="IP reputation" hint="AbuseIPDB + VirusTotal + geolocation, queried live">
        <form className="row" onSubmit={(e) => { e.preventDefault(); run(ip); }}>
          <input className="input grow mono" placeholder="Public IPv4 or IPv6 address, e.g. 185.220.101.1" value={ip} onChange={(e) => setIp(e.target.value)} />
          <button className="btn primary" disabled={busy || !ip.trim()}>{busy ? <RefreshCw size={14} className="spin" /> : <Crosshair size={14} />} {busy ? 'Checking' : 'Check'}</button>
        </form>
        {err && <div className="banner bad" style={{ margin: '14px 0 0' }}>{err}</div>}
      </Panel>
      {res && (
        <div style={{ marginTop: 14 }}>
          <div className={`verdict ${res.verdict}`}>
            {res.verdict === 'clean' ? <ShieldCheck size={26} color={SEV.Low} /> : <ShieldAlert size={26} color={res.verdict === 'malicious' ? SEV.Critical : res.verdict === 'suspicious' ? SEV.High : '#8494a8'} />}
            <div className="grow">
              <h2><span className="mono" style={{ fontSize: 17 }}>{res.ip}</span> · {words[res.verdict]}</h2>
              <div className="muted" style={{ fontSize: 12.5 }}>Checked {ago(res.checkedAt)}{res.cached ? ' (cached for 30 minutes)' : ''}</div>
            </div>
            {res.tracked ? <span className="badge Active">Tracked</span> : (a || v) && <button className="btn" onClick={track}><Check size={14} /> Track this IP</button>}
          </div>
          <div className="grid g-111">
            <Panel title="AbuseIPDB">
              {a ? (
                <dl className="kv">
                  <dt>Abuse confidence</dt><dd><Score value={a.score} /></dd>
                  <dt>Reports (30 d)</dt><dd>{fmt(a.totalReports)} from {fmt(a.distinctReporters)} reporters</dd>
                  <dt>Main activity</dt><dd>{a.type || '-'}</dd>
                  <dt>Categories</dt><dd>{a.categories.length ? a.categories.map((c) => <span className="tag" key={c}>{c}</span>) : '-'}</dd>
                  <dt>ISP</dt><dd>{a.isp || '-'}</dd>
                  <dt>Usage</dt><dd>{a.usageType || '-'}</dd>
                  <dt>Last reported</dt><dd>{a.lastSeen ? ago(a.lastSeen) : 'never'}</dd>
                  <dt>Tor exit</dt><dd>{a.isTor ? 'Yes' : 'No'}</dd>
                </dl>
              ) : <span className="muted">{res.errors.abuse}</span>}
            </Panel>
            <Panel title="VirusTotal">
              {v ? (
                <dl className="kv">
                  <dt>Engines flagging</dt><dd><b style={{ color: v.malicious ? SEV.Critical : SEV.Low }}>{v.malicious}</b> malicious, {v.suspicious} suspicious of {v.total}</dd>
                  <dt>Reputation</dt><dd>{v.reputation ?? '-'}</dd>
                  <dt>Network</dt><dd>{v.network || '-'}</dd>
                  <dt>AS owner</dt><dd>{[v.asn, v.asOwner].filter(Boolean).join(' ') || '-'}</dd>
                  <dt>Flagged by</dt><dd>{v.flagged.length ? v.flagged.map((f) => <span className="tag" key={f.engine}>{f.engine}: {f.result}</span>) : '-'}</dd>
                </dl>
              ) : <span className="muted">{res.errors.vt}</span>}
            </Panel>
            <Panel title="Location and network">
              {g ? (
                <dl className="kv">
                  <dt>Country</dt><dd>{g.countryName} ({g.country})</dd>
                  <dt>City</dt><dd>{g.city || '-'}</dd>
                  <dt>Coordinates</dt><dd>{g.lat}, {g.lon}</dd>
                  <dt>ISP</dt><dd>{g.isp || '-'}</dd>
                  <dt>Organisation</dt><dd>{g.org || '-'}</dd>
                  <dt>ASN</dt><dd>{g.asn || '-'}</dd>
                </dl>
              ) : <span className="muted">{res.errors.geo}</span>}
            </Panel>
          </div>
        </div>
      )}
    </>
  );
}

function Whois({ seed }) {
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState('');
  const run = useCallback(async (value) => {
    const tgt = String(value || '').trim();
    if (!tgt) return;
    setBusy(true); setErr(''); setRes(null);
    try { setRes(await api('/whois/' + encodeURIComponent(tgt))); } catch (e) { setErr(e.message); }
    setBusy(false);
  }, []);
  useEffect(() => { if (seed.tab === 'whois' && seed.value) { setTarget(seed.value); run(seed.value); } }, [seed, run]);
  const facts = res ? [
    ['Handle', res.handle], ['Name', res.name], ['Type', res.type], ['Country', res.country], ['Address range', res.range], ['CIDR', res.cidr],
    ['Registrar', res.registrar], ['Registered', day(res.registered)], ['Last changed', day(res.updated)], ['Expires', day(res.expires)],
    ['Name servers', res.nameservers.join(', ')], ['DNSSEC', res.dnssec == null ? '' : res.dnssec ? 'Signed' : 'Unsigned'], ['Status', res.status.join(', ')], ['WHOIS server', res.port43],
  ].filter(([, v]) => v && v !== '-') : [];
  return (
    <>
      <Panel title="WHOIS / RDAP" hint="registration data from the responsible registry">
        <form className="row" onSubmit={(e) => { e.preventDefault(); run(target); }}>
          <input className="input grow mono" placeholder="IP address or domain, e.g. 1.1.1.1 or example.com" value={target} onChange={(e) => setTarget(e.target.value)} />
          <button className="btn primary" disabled={busy || !target.trim()}>{busy ? <RefreshCw size={14} className="spin" /> : <Search size={14} />} {busy ? 'Looking up' : 'Look up'}</button>
        </form>
        {err && <div className="banner bad" style={{ margin: '14px 0 0' }}>{err}</div>}
      </Panel>
      {res && (
        <div className="grid g-11" style={{ marginTop: 14 }}>
          <Panel title={`Registration: ${res.target}`}>
            <dl className="kv">{facts.map(([k, v]) => [<dt key={k}>{k}</dt>, <dd key={k + 'v'}>{v}</dd>])}</dl>
          </Panel>
          <Panel title="Contacts">
            {res.entities.length === 0 ? <span className="muted">The registry did not publish contact entities for this record.</span> : res.entities.map((e, i) => (
              <div className="alert" key={i}>
                <div className="grow">
                  <div>{e.name || e.org}{e.org && e.name && e.org !== e.name ? ` · ${e.org}` : ''}</div>
                  <div className="meta">{[e.email, e.phone, e.address].filter(Boolean).join(' · ') || e.handle}</div>
                </div>
                <div>{e.roles.map((r) => <span className="tag" key={r}>{r}</span>)}</div>
              </div>
            ))}
          </Panel>
        </div>
      )}
    </>
  );
}

function BulkScan({ toast }) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [rows, setRows] = useState([]);
  const [err, setErr] = useState('');
  const ips = [...new Set(text.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];
  const run = async () => {
    setBusy(true); setErr(''); setRows([]);
    try { setRows(await api('/bulk', { method: 'POST', body: { ips: ips.slice(0, 10) } })); } catch (e) { setErr(e.message); }
    setBusy(false);
  };
  const exportCsv = () => {
    const cols = ['ip', 'verdict', 'score', 'severity', 'country', 'city', 'isp', 'usageType', 'totalReports', 'lastSeen', 'error'];
    const cell = (v) => { let s = v == null ? '' : String(v); if (/^[=+\-@]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const blob = new Blob([[cols.join(','), ...rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\n')], { type: 'text/csv' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'bulk-scan.csv';
    link.click();
    URL.revokeObjectURL(link.href);
    toast('Bulk scan exported', 'good');
  };
  return (
    <>
      <Panel title="Bulk scanner" hint="up to 10 addresses per run, one AbuseIPDB check each">
        <textarea className="textarea" placeholder={'One address per line, or separated by commas\n185.220.101.1\n45.155.205.233'} value={text} onChange={(e) => setText(e.target.value)} />
        <div className="row" style={{ marginTop: 10 }}>
          <button className="btn primary" disabled={busy || ips.length === 0} onClick={run}>{busy ? <RefreshCw size={14} className="spin" /> : <Radio size={14} />} {busy ? 'Scanning' : `Scan ${Math.min(ips.length, 10)} address${Math.min(ips.length, 10) === 1 ? '' : 'es'}`}</button>
          {ips.length > 10 && <span className="muted">Only the first 10 of {ips.length} will be scanned.</span>}
          <div className="grow" />
          {rows.length > 0 && <button className="btn" onClick={exportCsv}><Download size={14} /> Export results</button>}
        </div>
        {err && <div className="banner bad" style={{ margin: '14px 0 0' }}>{err}</div>}
      </Panel>
      {rows.length > 0 && (
        <Panel style={{ marginTop: 14 }} title="Results" hint={`${rows.filter((r) => r.verdict === 'malicious').length} malicious · ${rows.filter((r) => r.verdict === 'suspicious').length} suspicious · ${rows.filter((r) => r.verdict === 'clean').length} clean`}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Address</th><th>Verdict</th><th>Score</th><th>Reports</th><th>Country</th><th>Network</th><th>Last reported</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.ip}>
                    <td className="mono">{r.ip}</td>
                    {r.error ? <td colSpan={6} className="muted">{r.error}</td> : (
                      <>
                        <td><Badge value={r.verdict} /></td>
                        <td><Score value={r.score} /></td>
                        <td>{fmt(r.totalReports)}</td>
                        <td>{[r.city, r.countryName || r.country].filter(Boolean).join(', ') || '-'}</td>
                        <td>{r.isp || '-'}<div className="sub">{r.usageType}</div></td>
                        <td className="muted">{r.lastSeen ? ago(r.lastSeen) : 'never'}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </>
  );
}

function Investigate({ seed, setSeed, toast, reload }) {
  const tab = seed.tab;
  return (
    <>
      <div className="tabs">
        {[['ip', 'IP reputation'], ['whois', 'WHOIS / RDAP'], ['bulk', 'Bulk scanner']].map(([id, label]) => (
          <button key={id} className={`tab ${tab === id ? 'on' : ''}`} onClick={() => setSeed({ tab: id, value: '', n: seed.n })}>{label}</button>
        ))}
      </div>
      <div style={{ display: tab === 'ip' ? 'block' : 'none' }}><IpLookup seed={seed} toast={toast} reload={reload} /></div>
      <div style={{ display: tab === 'whois' ? 'block' : 'none' }}><Whois seed={seed} /></div>
      <div style={{ display: tab === 'bulk' ? 'block' : 'none' }}><BulkScan toast={toast} /></div>
    </>
  );
}

// ───────────────────────────── vulnerabilities ────────────────────────────
function Vulns() {
  const [q, setQ] = useState('');
  const [rw, setRw] = useState(false);
  const [data, setData] = useState(null);
  const [open, setOpen] = useState(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => {
      api(`/kev?q=${encodeURIComponent(q)}${rw ? '&ransomware=1' : ''}`).then((d) => { setData(d); setErr(''); }).catch((e) => setErr(e.message));
    }, 250);
    return () => clearTimeout(timer);
  }, [q, rw]);
  const meta = data && data.meta;
  return (
    <>
      <div className="grid kpis" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        <div className="kpi"><div className="label">In catalog</div><div className="value">{meta ? fmt(meta.total) : '-'}</div><div className="note">CVEs with confirmed exploitation</div></div>
        <div className="kpi"><div className="label">Added in 30 days</div><div className="value" style={{ color: SEV.High }}>{meta ? fmt(meta.added30d) : '-'}</div><div className="note">patch these first</div></div>
        <div className="kpi"><div className="label">Ransomware-linked</div><div className="value" style={{ color: SEV.Critical }}>{meta ? fmt(meta.ransomware) : '-'}</div><div className="note">known campaign use</div></div>
        <div className="kpi"><div className="label">Catalog version</div><div className="value" style={{ fontSize: 20, paddingTop: 6 }}>{meta ? meta.version || '-' : '-'}</div><div className="note">{meta && meta.released ? `released ${day(meta.released)}` : 'CISA KEV'}</div></div>
      </div>
      <div className="grid g-31">
        <Panel>
          <div className="row" style={{ marginBottom: 14 }}>
            <div className="search"><Search size={14} /><input className="input" placeholder="Search CVE, vendor or product" value={q} onChange={(e) => setQ(e.target.value)} /></div>
            <label className="row muted" style={{ gap: 6, cursor: 'pointer' }}><input type="checkbox" checked={rw} onChange={(e) => setRw(e.target.checked)} /> Ransomware-linked only</label>
            <span className="muted" style={{ fontSize: 12.5 }}>{data ? `${fmt(data.matched)} match${data.matched === 1 ? '' : 'es'}${data.matched > data.items.length ? `, showing newest ${data.items.length}` : ''}` : ''}</span>
          </div>
          {err && <div className="banner bad">{err}</div>}
          {data && data.items.length === 0 ? <Empty title={meta ? 'No vulnerabilities match' : 'KEV catalog not loaded yet'}>{meta ? 'Try a different search term.' : 'The backend retries the CISA feed automatically.'}</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>CVE</th><th>Vendor / product</th><th>Vulnerability</th><th>Added</th><th>Fix due</th><th /></tr></thead>
                <tbody>
                  {(data ? data.items : []).map((v) => [
                    <tr key={v.cve} className="click" onClick={() => setOpen(open === v.cve ? null : v.cve)}>
                      <td className="mono nowrap">{v.cve}</td>
                      <td>{v.vendor}<div className="sub">{v.product}</div></td>
                      <td>{v.name}</td>
                      <td className="nowrap muted">{v.added}</td>
                      <td className="nowrap muted">{v.due}</td>
                      <td>{v.ransomware && <span className="badge Critical">Ransomware</span>}</td>
                    </tr>,
                    open === v.cve && (
                      <tr key={v.cve + 'd'}>
                        <td colSpan={6} style={{ background: 'var(--panel-2)' }}>
                          <p style={{ marginBottom: 6 }}>{v.description}</p>
                          <p className="muted" style={{ marginBottom: 6 }}><b>Required action:</b> {v.action}</p>
                          <div className="row">{v.cwes.map((c) => <span className="tag" key={c}>{c}</span>)}<a href={`https://nvd.nist.gov/vuln/detail/${v.cve}`} target="_blank" rel="noreferrer">NVD entry <ExternalLink size={12} /></a></div>
                        </td>
                      </tr>
                    ),
                  ])}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
        <Panel title="Most affected vendors">
          {meta && meta.topVendors.length ? <Bars data={meta.topVendors} color="#ff9f43" /> : <Empty title="No data" />}
        </Panel>
      </div>
    </>
  );
}

// ───────────────────────────────── pulses ─────────────────────────────────
function Pulses() {
  const [items, setItems] = useState(null);
  const [err, setErr] = useState('');
  useEffect(() => { api('/pulses').then(setItems).catch((e) => { setErr(e.message); setItems([]); }); }, []);
  if (!items) return <Empty title="Loading pulses from AlienVault OTX" />;
  if (err) return <div className="banner">{err}. Add ALIENVAULT_KEY to backend/.env and restart to see community threat pulses here.</div>;
  if (items.length === 0) return <Empty title="No pulses in your OTX feed">Subscribe to a few authors on otx.alienvault.com and they will show up here.</Empty>;
  return (
    <div className="grid g-11">
      {items.map((p) => (
        <Panel key={p.id} title={p.name} end={<a href={`https://otx.alienvault.com/pulse/${p.id}`} target="_blank" rel="noreferrer" title="Open on OTX"><ExternalLink size={14} /></a>}>
          <p className="muted" style={{ marginBottom: 10, fontSize: 13 }}>{p.description || 'No description provided.'}</p>
          <div style={{ marginBottom: 8 }}>
            {p.malware.map((m) => <span className="tag" style={{ color: SEV.Critical, borderColor: 'rgba(255,92,92,.4)' }} key={m}>{m}</span>)}
            {p.attackIds.map((m) => <span className="tag" style={{ color: '#3ea6ff', borderColor: 'rgba(62,166,255,.4)' }} key={m}>{m}</span>)}
            {p.tags.map((m) => <span className="tag" key={m}>{m}</span>)}
          </div>
          <div className="dim" style={{ fontSize: 12 }}>
            {p.author} · {fmt(p.indicators)} indicators · TLP {String(p.tlp).toUpperCase()} · updated {day(p.modified || p.created)}
            {p.countries.length > 0 && ` · targets ${p.countries.join(', ')}`}{p.adversary && ` · ${p.adversary}`}
          </div>
        </Panel>
      ))}
    </div>
  );
}

// ───────────────────────────────── sources ────────────────────────────────
function Sources({ health }) {
  if (!health) return <Empty title="Backend not reachable">Start it with ./start.sh in the project folder.</Empty>;
  const q = health.quota;
  const up = (s) => `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return (
    <>
      <div className="grid g-111">
        {health.sources.map((s) => {
          const state = !s.configured ? ['No API key', 'Medium'] : s.lastError && (!s.lastOk || s.lastErrorAt > s.lastOk) ? ['Error', 'Critical'] : s.lastOk ? ['Connected', 'Low'] : ['Ready', 'Active'];
          return (
            <Panel key={s.id} title={s.name} end={<span className={`badge ${state[1]}`}>{state[0]}</span>}>
              <p className="muted" style={{ fontSize: 13, marginBottom: 10 }}>{s.role}</p>
              <dl className="kv" style={{ gridTemplateColumns: '110px 1fr', fontSize: 12.5 }}>
                <dt>Access</dt><dd>{s.needsKey ? 'Free API key' : 'Open, no key'}</dd>
                <dt>Last success</dt><dd>{s.lastOk ? ago(s.lastOk) : s.configured ? 'not used yet' : '-'}</dd>
                {s.items > 0 && [<dt key="a">Records</dt>, <dd key="b">{fmt(s.items)}</dd>]}
                {s.lastError && [<dt key="c">Last error</dt>, <dd key="d" style={{ color: SEV.High }}>{s.lastError} ({ago(s.lastErrorAt)})</dd>]}
                {s.note && [<dt key="e">Note</dt>, <dd key="f">{s.note}</dd>]}
              </dl>
              {!s.configured && <p style={{ fontSize: 12.5, marginTop: 10 }}>Set <span className="mono">{s.env}</span> in <span className="mono">backend/.env</span>, then restart. <a href={s.signup} target="_blank" rel="noreferrer">Get a free key</a></p>}
            </Panel>
          );
        })}
      </div>
      <div className="grid g-11">
        <Panel title="API budget" hint="free-tier limits are respected automatically">
          <dl className="kv" style={{ gridTemplateColumns: '220px 1fr' }}>
            <dt>AbuseIPDB checks used today</dt><dd>{fmt(q.abuseChecksToday)} of {fmt(q.abuseCheckBudget)} budgeted{q.abuseRemaining != null ? ` · ${fmt(q.abuseRemaining)} left per AbuseIPDB` : ''}</dd>
            <dt>Last blacklist pull</dt><dd>{q.blacklistLastPull ? ago(q.blacklistLastPull) : 'never'}</dd>
            <dt>Next blacklist pull</dt><dd>{q.blacklistNextPull ? `${clock(q.blacklistNextPull)} local time` : 'on next start with a key'}</dd>
            <dt>Hosts awaiting classification</dt><dd>{fmt(q.pendingClassification)}</dd>
          </dl>
        </Panel>
        <Panel title="System">
          <dl className="kv" style={{ gridTemplateColumns: '220px 1fr' }}>
            <dt>Storage</dt><dd>{health.storage}</dd>
            <dt>Indicators stored</dt><dd>{fmt(health.threats)}</dd>
            <dt>Backend uptime</dt><dd>{up(health.uptimeSec)}</dd>
            <dt>Auto-block threshold</dt><dd>{health.autoBlockScore ? `score ${health.autoBlockScore} and above` : 'off (set AUTO_BLOCK_SCORE in backend/.env)'}</dd>
            <dt>Version</dt><dd>CTI Dashboard Pro {health.version}</dd>
          </dl>
        </Panel>
      </div>
    </>
  );
}

// ─────────────────────────────────── app ──────────────────────────────────
const VIEWS = {
  overview: ['Overview', 'Current threat picture across all feeds'],
  indicators: ['Indicators', 'Malicious infrastructure reported by the feeds'],
  log: ['Live log', 'Events as the backend records them'],
  map: ['Threat map', 'Geographic spread of tracked hosts'],
  investigate: ['Investigate', 'On-demand reputation, registration and bulk checks'],
  vulns: ['Vulnerabilities', 'CISA Known Exploited Vulnerabilities catalog'],
  pulses: ['Threat pulses', 'Community intelligence from AlienVault OTX'],
  sources: ['Sources', 'Feed health, API budget and storage'],
};

export default function App() {
  const [view, setView] = useState('overview');
  const [threats, setThreats] = useState([]);
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [health, setHealth] = useState(null);
  const [kev, setKev] = useState([]);
  const [events, setEvents] = useState([]);
  const [live, setLive] = useState(socket.connected);
  const [down, setDown] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toasts, setToasts] = useState([]);
  const [selected, setSelected] = useState(null);
  const [paused, setPausedState] = useState(false);
  const [seed, setSeed] = useState({ tab: 'ip', value: '', n: 0 });
  const [now, setNow] = useState(new Date());
  const pausedRef = useRef(false);
  const reloadTimer = useRef(null);

  const toast = useCallback((message, tone = '') => {
    const id = Math.random().toString(36).slice(2);
    setToasts((t) => [...t.slice(-3), { id, message, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  }, []);

  const load = useCallback(async () => {
    try {
      const [t, s, a, h] = await Promise.all([api('/threats'), api('/stats'), api('/alerts'), api('/health')]);
      setThreats(t); setStats(s); setAlerts(a); setHealth(h); setDown(false);
      api('/kev').then((d) => setKev(d.items.slice(0, 8))).catch(() => {});
    } catch (_) {
      setDown(true);
    }
  }, []);
  const loadSoon = useCallback(() => {
    clearTimeout(reloadTimer.current);
    reloadTimer.current = setTimeout(load, 700);
  }, [load]);

  useEffect(() => {
    load();
    api('/log').then(setEvents).catch(() => {});
    const poll = setInterval(load, 30000);
    const tick = setInterval(() => setNow(new Date()), 1000);
    const onLog = (e) => { if (!pausedRef.current) setEvents((list) => (list.some((x) => x.id === e.id) ? list : [e, ...list].slice(0, 400))); };
    const onAlert = (a) => { setAlerts((list) => [a, ...list.filter((x) => x.id !== a.id)].slice(0, 200)); toast(a.message, 'bad'); };
    const onUp = () => { setLive(true); loadSoon(); };
    const onDown = () => setLive(false);
    socket.on('connect', onUp);
    socket.on('disconnect', onDown);
    socket.on('log', onLog);
    socket.on('alert', onAlert);
    socket.on('changed', loadSoon);
    return () => {
      clearInterval(poll); clearInterval(tick);
      socket.off('connect', onUp); socket.off('disconnect', onDown); socket.off('log', onLog); socket.off('alert', onAlert); socket.off('changed', loadSoon);
    };
  }, [load, loadSoon, toast]);

  const setPaused = (v) => {
    pausedRef.current = v;
    setPausedState(v);
    if (!v) api('/log').then(setEvents).catch(() => {});
  };
  const refresh = async () => {
    setBusy(true);
    try {
      const { results } = await api('/refresh', { method: 'POST' });
      results.forEach((r) => toast(`${r.source}: ${r.error || r.skipped || (r.fresh != null ? `${r.fresh} new of ${r.total}` : `${fmt(r.total)} entries`)}`, r.error ? 'bad' : r.skipped ? '' : 'good'));
      await load();
    } catch (e) {
      toast(e.message, 'bad');
    }
    setBusy(false);
  };
  const setStatus = async (ip, block) => {
    try {
      const t = await api(`/threats/${encodeURIComponent(ip)}/${block ? 'block' : 'unblock'}`, { method: 'POST' });
      setThreats((list) => list.map((x) => (x.ip === ip ? t : x)));
      toast(`${ip} ${block ? 'added to' : 'removed from'} the blocklist`, 'good');
      loadSoon();
    } catch (e) { toast(e.message, 'bad'); }
  };
  const remove = async (ip) => {
    try { await api(`/threats/${encodeURIComponent(ip)}`, { method: 'DELETE' }); setSelected(null); toast(`${ip} removed`, ''); load(); } catch (e) { toast(e.message, 'bad'); }
  };
  const ack = async () => {
    try { await api('/alerts/ack', { method: 'POST', body: {} }); setAlerts((list) => list.map((a) => ({ ...a, ack: true }))); } catch (e) { toast(e.message, 'bad'); }
  };
  const investigate = (tab, value) => { setSelected(null); setSeed((s) => ({ tab, value, n: s.n + 1 })); setView('investigate'); };

  const selectedThreat = selected ? threats.find((t) => t.ip === selected) : null;
  const select = (ip) => { if (threats.some((t) => t.ip === ip)) setSelected(ip); else toast(`${ip} is no longer tracked`); };
  const openAlerts = alerts.filter((a) => !a.ack).length;
  const missingKeys = health ? health.sources.filter((s) => s.needsKey && !s.configured).map((s) => s.name) : [];
  const nav = [
    ['Monitor', [['overview', LayoutDashboard], ['indicators', ShieldAlert, threats.length], ['log', Activity], ['map', Globe]]],
    ['Analyse', [['investigate', Crosshair], ['vulns', Bug, stats && stats.kev ? stats.kev.added30d : 0], ['pulses', Rss]]],
    ['System', [['sources', Plug]]],
  ];

  return (
    <div className="app">
      <aside className="rail">
        <div className="brand">
          <div className="brand-mark"><ShieldAlert size={18} /></div>
          <div><b>CTI Dashboard</b><span>Threat intelligence</span></div>
        </div>
        {nav.map(([label, items]) => (
          <div key={label}>
            <div className="nav-label">{label}</div>
            {items.map(([id, Icon, count]) => (
              <button key={id} className={`nav ${view === id ? 'on' : ''}`} onClick={() => setView(id)}>
                <Icon size={16} /> {VIEWS[id][0]}
                {count > 0 && <span className="count">{fmt(count)}</span>}
              </button>
            ))}
          </div>
        ))}
        <div className="rail-foot">
          {health ? `${health.storage} storage · v${health.version}` : 'Connecting'}
          <br />Live data from open and free-tier feeds
        </div>
      </aside>

      <div className="main">
        <header className="top">
          <div className="grow">
            <h1>{VIEWS[view][0]}</h1>
            <div className="sub">{VIEWS[view][1]}</div>
          </div>
          <span className={`pill ${live && !down ? 'live' : 'off'}`}><span className="dot" /> {down ? 'Backend offline' : live ? 'Live' : 'Reconnecting'}</span>
          <span className="pill" title="Local time">{now.toLocaleTimeString('en-GB')} · {now.toLocaleDateString('en-GB')}</span>
          {openAlerts > 0 && <button className="btn danger" onClick={() => setView('overview')}><Bell size={14} /> {openAlerts}</button>}
          <button className="btn" onClick={refresh} disabled={busy || down}><RefreshCw size={14} className={busy ? 'spin' : ''} /> Refresh feeds</button>
          <a className="btn" href="/api/export/threats.csv"><Download size={14} /> CSV</a>
          <a className="btn primary" href="/api/report.pdf"><FileText size={14} /> PDF report</a>
        </header>

        <main className="content">
          {down && <div className="banner bad"><AlertTriangle size={14} style={{ verticalAlign: -2 }} /> The backend on port 5000 is not answering. Start it with <span className="mono">./start.sh</span> (or <span className="mono">node server.js</span> in the backend folder); this page reconnects on its own.</div>}
          {!down && missingKeys.length > 0 && view === 'overview' && <div className="banner">Running without {missingKeys.join(', ')}. Keyless feeds still work; add the missing keys in <span className="mono">backend/.env</span> for the full picture.</div>}
          {view === 'overview' && <Overview stats={stats} alerts={alerts} kev={kev} onAck={ack} go={setView} select={select} />}
          {view === 'indicators' && <Indicators threats={threats} select={select} setStatus={setStatus} />}
          {view === 'log' && <LiveLog events={events} paused={paused} setPaused={setPaused} clear={() => setEvents([])} />}
          {view === 'map' && <ThreatMap threats={threats} stats={stats} select={select} />}
          <div style={{ display: view === 'investigate' ? 'block' : 'none' }}><Investigate seed={seed} setSeed={setSeed} toast={toast} reload={load} /></div>
          {view === 'vulns' && <Vulns />}
          {view === 'pulses' && <Pulses />}
          {view === 'sources' && <Sources health={health} />}
        </main>
      </div>

      <Drawer t={selectedThreat} close={() => setSelected(null)} setStatus={setStatus} investigate={investigate} remove={remove} />
      <div className="toasts">{toasts.map((t) => <div key={t.id} className={`toast ${t.tone}`}>{t.message}</div>)}</div>
    </div>
  );
}
