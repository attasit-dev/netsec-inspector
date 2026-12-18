import { gradeHeaders, cookieIssues, subnet, detectWaf, detectCms, ncsaChecks, keepAliveSeconds, isIp, ptrName, summarizeRdap, analyzeSpf, analyzeDmarc, findTxt, parseCymru, dnsblStatus, txtJoin, reverseIp, DNSBLS, DNSBL_INFO, EXPOSE, EXPOSE_FIX, typoCandidates, analyzeCaa, snapshot, pool, DKIM_SELECTORS, csfTag } from './lib.js';

import { analyzePage } from './page.js';
import { nativeCall, hostInfo, tlsChecks, nativeRows, RISKY_PORTS, why } from './native.js';
const $ = (id) => document.getElementById(id);
const row = (label, ok, note) => {
  const d = document.createElement('div');
  d.className = 'row';
  const a = document.createElement('span'); a.className = ok === null ? 'muted' : ok ? 'ok' : 'bad'; a.textContent = (ok === null ? '•' : ok ? '✓' : '✗') + ' ' + label;
  const b = document.createElement('span'); b.className = 'note muted'; b.textContent = note;
  d.append(a, b);
  return d;
};
const section = (title, rows) => {
  const h = document.createElement('div'); h.className = 'sec'; h.textContent = title;
  return [h, ...rows];
};

document.querySelectorAll('nav button').forEach((b) => (b.onclick = () => {
  document.querySelectorAll('nav button, section').forEach((e) => e.classList.remove('on'));
  b.classList.add('on'); $(b.dataset.tab).classList.add('on');
}));

async function doh(name, type) {
  const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`);
  return (await r.json()).Answer?.map((a) => a.data) || [];
}

let report = null;
const hostReady = hostInfo(); // null when the optional NetSec Host is not installed

const get = (url, opt = {}) => fetch(url, { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(6000), ...opt });

async function dnssec(host) {
  try { return (await (await get(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A&do=1`)).json()).AD === true; }
  catch { return null; }
}

// Chrome upgrades HSTS hosts to HTTPS internally, which also shows up as a redirect here.
async function port80(host) {
  try { return (await get(`http://${host}/`, { redirect: 'manual' })).type === 'opaqueredirect' ? 'redirect' : 'open'; }
  catch { return 'closed'; } // refused or timed out
}

async function cmsFacts(url, headers) {
  try {
    const html = (await (await get(url)).text()).slice(0, 300000);
    const cms = detectCms(html, headers);
    if (!cms?.loginPath) return { cms, loginExposed: null, html };
    const r = await get(new URL(cms.loginPath, url));
    return { cms, loginExposed: r.ok && (await r.text()).includes(cms.loginMark), html };
  } catch { return { cms: null, loginExposed: null, html: '' }; }
}

async function inspect() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const key = 'tab' + tab.id;
  const rec = (await chrome.storage.session.get(key))[key];
  if (!rec || !/^https?:/.test(rec.url)) {
    $('site').textContent = 'ไม่มีข้อมูลหน้านี้ กรุณา reload หน้าเว็บ (F5) แล้วเปิดใหม่';
    return;
  }
  const host = new URL(rec.url).hostname;
  const g = gradeHeaders(rec.url, rec.headers);
  $('grade').textContent = g.grade;
  $('grade').className = 'grade ' + (g.score >= 75 ? 'ok' : 'bad');
  $('score').textContent = `${g.score}/100`;
  $('site').textContent = `${host} (HTTP ${rec.status})`;
  $('checks').replaceChildren(...g.checks.map((c) => row(c.name + csfTag(c), c.ok, c.note)));

  const [a, aaaa] = await Promise.all([doh(host, 'A').catch(() => []), doh(host, 'AAAA').catch(() => [])]);
  $('server').replaceChildren(
    row('IP ที่เชื่อมต่อ', null, rec.ip || '-'),
    row('DNS A', null, a.join(', ') || '-'),
    row('DNS AAAA', null, aaaa.join(', ') || '-'),
  );

  const rawCookies = await chrome.cookies.getAll({ url: rec.url });
  const ck = cookieIssues(rawCookies, rec.url.startsWith('https://'));
  $('cookies').replaceChildren(...(ck.length ? ck.map((c) => row(c.name, c.issues.length === 0, c.issues.join(', ') || 'OK')) : [row('ไม่มี cookie', null, '')]));

  $('ncsa').textContent = 'กำลังตรวจ...';
  const https = rec.url.startsWith('https://');
  const [sec, p80, cf] = await Promise.all([dnssec(host), https ? port80(host) : 'open', cmsFacts(rec.url, rec.headers)]);
  const ncsa = ncsaChecks({ keepAlive: keepAliveSeconds(rec.headers), https, port80: p80, dnssec: sec, ...cf, waf: detectWaf(rec.headers, rawCookies.map((c) => c.name)) });
  $('ncsa').replaceChildren(...ncsa.map((c) => row(c.name + csfTag(c), c.ok, c.note)));

  const pg = analyzePage(cf.html, rec.url, rec.headers);
  $('page').replaceChildren(...pg.checks.map((c) => row(c.name + csfTag(c), c.ok, c.note)));
  report = { url: rec.url, checkedAt: new Date().toISOString(), ip: rec.ip, dns: { a, aaaa }, ...g, cookies: ck, headers: rec.headers, ncsa, page: pg.checks, libs: pg.libs };
  // TLS via NetSec Host takes a few seconds; the report is usable meanwhile and gains these rows when they arrive
  if (https) hostReady.then(async (h) => {
    if (!h || h.error) return;
    const t = tlsChecks(await nativeCall({ op: 'tls', host, port: 443 }), 'NetSec Host');
    if (!report.page.some((c) => c.id === 'tls-ver' && c.note.includes('NetSec Host'))) report.page = [...report.page.filter((c) => !c.id.startsWith('tls-')), ...t];
    $('page').append(...t.map((c) => row(c.name + csfTag(c), c.ok, c.note)));
  });
  report.vulns = await osv(pg.libs);
  $('vulns').replaceChildren(...(pg.libs.length ? report.vulns.map((v) => row(`${v.name} ${v.version}`, v.error ? null : !v.ids.length, v.error || (v.ids.length ? `${v.ids.length} ช่องโหว่: ${v.ids.slice(0, 4).join(', ')}${v.ids.length > 4 ? ' …' : ''}` : 'ไม่พบช่องโหว่ที่รู้จัก')))
    : [row('ไม่พบ library ที่ระบุเวอร์ชันได้', null, '')]));
}

// Known vulnerabilities of detected JS libraries from OSV.dev (GitHub Advisory Database, CC-BY 4.0). Sends only library name + version.
async function osv(libs) {
  if (!libs.length) return [];
  try {
    const r = await get('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: libs.map((l) => ({ package: { name: l.name, ecosystem: 'npm' }, version: l.version })) }) });
    const j = await r.json();
    return libs.map((l, i) => ({ ...l, ids: (j.results?.[i]?.vulns || []).map((v) => v.id) }));
  } catch { return libs.map((l) => ({ ...l, ids: [], error: 'เชื่อมต่อ OSV.dev ไม่ได้' })); }
}

// Light probe for files that must never be public. Only on user click, only for sites the user is allowed to test.
$('expose').onclick = async () => {
  if (!report) return;
  if (!$('exposeOk').checked) { $('exposeOut').textContent = 'กรุณายืนยันว่าเป็นเว็บที่ดูแลหรือได้รับอนุญาตก่อน'; return; }
  const origin = new URL(report.url).origin;
  const out = [];
  $('exposeOut').textContent = 'กำลังตรวจ...';
  for (const [path, name, test] of EXPOSE) {
    let hit = false;
    try { const r = await get(origin + path, { redirect: 'manual' }); hit = r.status === 200 && test((await r.text()).slice(0, 20000)); } catch { /* unreachable = not exposed */ }
    out.push({ id: 'expose', path, name: `ไฟล์เปิดหลุด: ${name}`, ok: !hit, note: hit ? `เปิดได้ที่ ${path}` : 'ไม่พบ', fix: hit ? EXPOSE_FIX : null });
    await new Promise((s) => setTimeout(s, 300));
  }
  let sec = null;
  try { const r = await get(origin + '/.well-known/security.txt'); sec = r.status === 200 && /^Contact:/mi.test(await r.text()); } catch { sec = false; }
  out.push({ id: 'securitytxt', name: 'security.txt (ช่องทางแจ้งช่องโหว่)', ok: sec, note: sec ? 'มี /.well-known/security.txt' : 'ไม่มี',
    fix: sec ? null : `สร้างไฟล์ /.well-known/security.txt (RFC 9116) เช่น\nContact: mailto:security@${new URL(report.url).hostname}\nExpires: ${new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10)}T00:00:00Z\nPreferred-Languages: th, en` });
  // with NetSec Host: real port check of this server (same consent checkbox), used for NCSA 6.2 "open 443 only, close 80"
  if (await hostReady) {
    const r = await nativeCall({ op: 'tcp', host: new URL(report.url).hostname, ports: RISKY_PORTS });
    const open = (r?.ports || []).filter((x) => x.open).map((x) => x.port);
    const extra = open.filter((x) => x !== 443);
    out.push({ id: 'ports', name: 'Port ที่เปิดจากภายนอก (NetSec Host)', ok: r?.error ? null : !extra.length,
      note: r?.error ? `ตรวจไม่ได้: ${why(r.error)}` : `เปิด: ${open.join(', ') || 'ไม่พบ'} (ตรวจ ${RISKY_PORTS.length} port)`,
      fix: extra.length ? `ตั้ง firewall แบบ Deny by Default ให้เปิดเฉพาะ 443 ปิด ${extra.join(', ')} (หรือจำกัดให้เข้าได้เฉพาะ IP/VPN ขององค์กร)` : null });
  }
  report.exposure = out;
  $('exposeOut').replaceChildren(...out.filter((c) => c.ok === false || c.id === 'securitytxt' || c.id === 'ports').map((c) => row(c.name + csfTag(c), c.ok, c.note)),
    row(`ตรวจ ${EXPOSE.length} path`, !out.some((c) => c.id === 'expose' && !c.ok), out.some((c) => c.id === 'expose' && !c.ok) ? 'พบไฟล์ที่ไม่ควรเปิด' : 'ไม่พบไฟล์ที่ไม่ควรเปิด'));
};

// Daily re-check (background.js) of headers grade and domain expiry; notifies on change.
async function showWatch() {
  const { watch = [] } = await chrome.storage.local.get('watch');
  $('watchList').replaceChildren(...(watch.length ? watch.map((w) => {
    const d = row(new URL(w.url).hostname, null, w.last ? `เกรด ${w.last.grade}${w.last.expiry ? ` · โดเมนหมดอายุ ${w.last.expiry}` : ''} · ${new Date(w.last.at).toLocaleDateString('th-TH')}` : 'ยังไม่ได้ตรวจ');
    const b = document.createElement('button'); b.textContent = 'เลิกติดตาม';
    b.onclick = async () => { await chrome.storage.local.set({ watch: watch.filter((x) => x.url !== w.url) }); showWatch(); };
    d.append(b); return d;
  }) : [row('ยังไม่มี', null, 'กด "ติดตามเว็บนี้" ในแท็บ Security')]));
}
$('watch').onclick = async () => {
  if (!report) return;
  const { watch = [] } = await chrome.storage.local.get('watch');
  const url = new URL(report.url).origin + '/';
  if (!watch.some((w) => w.url === url)) watch.push({ url, last: { grade: report.grade, at: report.checkedAt } });
  await chrome.storage.local.set({ watch });
  $('watch').textContent = 'ติดตามแล้ว (ดูที่ Network Tools)';
  showWatch();
};
showWatch();

hostReady.then((h) => $('hostStatus').replaceChildren(row('NetSec Host', h && !h.error ? true : null, h && !h.error ? `ติดตั้งแล้ว v${h.version} (${h.engine || `PowerShell ${h.ps}`}) รายงานจะมี Ping, Traceroute, TLS, SMTP, Port, DNS server เพิ่ม` : 'ยังไม่ได้ติดตั้ง (ไม่บังคับ ใช้งานได้ตามปกติ)')));
$('hostPage').onclick = () => chrome.tabs.create({ url: 'native.html' });

$('export').onclick = () => {
  if (!report) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  a.download = `netsec-${new URL(report.url).hostname}.json`;
  a.click();
};

$('audit').onclick = async () => {
  if (!report) return;
  // keep the previous audit of this host so the report can show before/after
  const hk = 'hist:' + new URL(report.url).hostname;
  const h = (await chrome.storage.local.get(hk))[hk] || {};
  const prev = h.cur?.checkedAt === report.checkedAt ? h.prev : h.cur; // same check opened twice keeps the older baseline
  await chrome.storage.local.set({ [hk]: { cur: snapshot(report), prev: prev || null } });
  await chrome.storage.session.set({ report: { ...report, prev: prev || null } });
  chrome.tabs.create({ url: 'report.html' });
};

$('calc').onclick = () => {
  try {
    const s = subnet($('cidr').value);
    subnetResult = [['ค่าที่กรอก', $('cidr').value.trim()], ...Object.entries(s)]; // array keeps order in storage
    $('subnetOut').textContent = Object.entries(s).map(([k, v]) => `${k.padEnd(10)} ${v}`).join('\n');
  } catch (e) { $('subnetOut').textContent = e.message; }
};

let subnetResult = null;
let lookup = null;
const RECORDS = ['A', 'AAAA', 'CAA', 'CNAME', 'DNAME', 'MX', 'NAPTR', 'NS', 'NSEC3PARAM', 'SOA', 'TLSA', 'TXT'];
const NEEDS_SERVER = ['Ping (ICMP)', 'Traceroute', 'TLS version / Certificate', 'SMTP (port 25)', 'TCP port', 'ตรวจสุขภาพ DNS server'];
const R = (label, value, ok = null, fix = null) => ({ label, value: value || '-', ok, fix });
const dq = (name, type) => doh(name, type).catch(() => []);

async function whoisRows(q) {
  try {
    const r = await fetch(`https://rdap.org/${isIp(q) ? 'ip' : 'domain'}/${encodeURIComponent(q)}`);
    if (!r.ok) return [R('Whois', `RDAP HTTP ${r.status}`, false)];
    return summarizeRdap(await r.json()).map(([k, v]) => R(k, v));
  } catch (e) { return [R('Whois', 'ผิดพลาด: ' + e.message, false)]; }
}

async function mailRows(q, want, selector) {
  const rows = [];
  const txt = (n) => dq(n, 'TXT');
  if (want('SPF')) { const a = analyzeSpf(await txt(q)); rows.push(R('SPF', a.value, a.ok, a.fix)); }
  if (want('DMARC')) { const a = analyzeDmarc(await txt('_dmarc.' + q)); rows.push(R('DMARC', a.value, a.ok, a.fix)); }
  if (want('DKIM')) {
    const sels = selector ? [selector] : DKIM_SELECTORS;
    const found = (await Promise.all(sels.map(async (s) => [s, findTxt(await txt(`${s}._domainkey.${q}`), /v=DKIM1|(^|;)\s*p=/i)]))).filter(([, v]) => v);
    rows.push(found.length ? R('DKIM', found.map(([s, v]) => `${s}: ${v.slice(0, 120)}${v.length > 120 ? '…' : ''}`).join('\n'), true)
      : R('DKIM', selector ? `ไม่พบที่ selector "${selector}"` : `ไม่พบใน selector ที่ใช้บ่อย (${sels.join(', ')})`, null, 'ใส่ชื่อ selector ที่ระบบอีเมลใช้ (ดูใน header DKIM-Signature: s=) แล้วค้นหาใหม่'));
  }
  if (want('BIMI')) { const v = findTxt(await txt('default._bimi.' + q), /^v=BIMI1/i); rows.push(R('BIMI', v || 'ไม่พบ BIMI record', v ? true : null)); }
  if (want('MTA-STS')) {
    const v = findTxt(await txt('_mta-sts.' + q), /^v=STSv1/i);
    let policy = '';
    if (v) try { const r = await fetch(`https://mta-sts.${q}/.well-known/mta-sts.txt`, { cache: 'no-store' }); policy = r.ok ? (await r.text()).match(/mode:\s*\w+/i)?.[0] || 'อ่าน policy ไม่ได้' : `policy HTTP ${r.status}`; } catch { policy = 'เปิดไฟล์ policy ไม่ได้'; }
    rows.push(v ? R('MTA-STS', `${v}\n${policy}`, /mode:\s*enforce/i.test(policy) ? true : null) : R('MTA-STS', 'ไม่พบ MTA-STS record', null, 'เพิ่ม TXT _mta-sts และไฟล์ policy ที่ https://mta-sts.<โดเมน>/.well-known/mta-sts.txt'));
  }
  if (want('DANE')) {
    const mx = (await dq(q, 'MX')).map((m) => m.split(' ')[1]?.replace(/\.$/, '')).filter(Boolean);
    const t = await Promise.all(mx.slice(0, 3).map(async (h) => [h, await dq(`_25._tcp.${h}`, 'TLSA')]));
    const has = t.filter(([, r]) => r.length);
    rows.push(R('DANE (TLSA ของ MX)', mx.length ? (has.length ? has.map(([h, r]) => `${h}: ${r[0]}`).join('\n') : `ไม่มี TLSA ที่ ${mx.slice(0, 3).join(', ')}`) : 'ไม่มี MX', has.length ? true : null));
  }
  if (want('TLSRPT')) { const v = findTxt(await txt('_smtp._tls.' + q), /^v=TLSRPTv1/i); rows.push(R('TLSRPT', v || 'ไม่พบ TLSRPT record', v ? true : null)); }
  return rows;
}

async function ipRows(ips, want) {
  const rows = [];
  for (const ip of ips.filter((x) => !x.includes(':')).slice(0, 2)) {
    if (want('ASN')) {
      const t = (await dq(reverseIp(ip) + '.origin.asn.cymru.com', 'TXT'))[0];
      if (t) {
        const c = parseCymru(t);
        const name = (await dq(`AS${c.asn.split(' ')[0]}.asn.cymru.com`, 'TXT'))[0];
        const org = name ? txtJoin(name).split('|').pop().trim() : '';
        const cdn = /incapsula|imperva|cloudflare|akamai|fastly|cloudfront|sucuri|stackpath|edgecast/i.test(org);
        rows.push(R(`ASN (${ip})`, `AS${c.asn} ${org}\nIP block: ${c.prefix}  ประเทศ: ${c.cc}  RIR: ${c.rir}`, null,
          cdn ? 'IP นี้เป็นของผู้ให้บริการ CDN/WAF ไม่ใช่ server ขององค์กรโดยตรง ผล Blacklist จึงสะท้อนผู้ให้บริการ ควรตรวจ IP ของ mail server แยก' : null));
      } else rows.push(R(`ASN (${ip})`, 'ไม่พบข้อมูล'));
    }
    if (want('BLACKLIST')) {
      const res = await Promise.all(DNSBLS.map(async (bl) => [bl, dnsblStatus(await dq(`${reverseIp(ip)}.${bl}`, 'A'))]));
      const clean = res.filter(([, st]) => st.ok === true).map(([bl]) => bl);
      if (clean.length) rows.push(R(`Blacklist (${ip})`, `ไม่พบใน ${clean.length} รายการ: ${clean.join(', ')}`, true));
      res.filter(([, st]) => st.ok !== true).forEach(([bl, st]) => {
        const [name, advice] = DNSBL_INFO[bl] || [];
        rows.push(R(`${bl}${name ? ` - ${name}` : ''} (${ip})`, st.value, st.ok, st.ok === false ? advice || 'ตรวจสอบสาเหตุ (เช่น เครื่องถูกใช้ส่ง spam) แก้ไข แล้วขอถอดชื่อที่เว็บไซต์ของ blacklist นั้น' : null));
      });
    }
  }
  if (!rows.length && ips.some((x) => x.includes(':'))) rows.push(R('IP', 'ยังไม่รองรับ IPv6 สำหรับ ASN / Blacklist'));
  return rows;
}

// Lookalike domains that are registered (have NS records). Only DNS queries, nothing is sent to the lookalike sites.
async function typoRows(q) {
  const base = q.replace(/^www\./, '');
  const cands = typoCandidates(base);
  const hits = (await pool(cands, 8, async (d) => ((await dq(d, 'NS')).length ? d : null))).filter(Boolean);
  const ips = await pool(hits, 8, async (d) => (await dq(d, 'A'))[0] || 'ไม่มี A record');
  return [R('ตรวจโดเมนคล้าย', `ตรวจ ${cands.length} ชื่อ พบที่จดแล้ว ${hits.length} ชื่อ`, hits.length ? null : true),
    ...hits.map((d, i) => R(`โดเมนคล้าย: ${d}`, `IP: ${ips[i]}`, null, 'ตรวจว่าเป็นของหน่วยงานหรือไม่ ถ้าไม่ใช่ ให้เฝ้าระวัง'))];
}

async function webRows(q, want) {
  const rows = [];
  const get = (u, o) => fetch(u, { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(8000), ...o });
  if (want('HTTP')) {
    try { const r = await get(`http://${q}/`, { redirect: 'manual' }); rows.push(r.type === 'opaqueredirect' ? R('HTTP (port 80)', 'redirect (ไป HTTPS หรือ Chrome บังคับ HTTPS จาก HSTS)', true) : R('HTTP (port 80)', `ตอบกลับ HTTP ${r.status} โดยไม่ redirect`, false, 'redirect HTTP ไป HTTPS หรือปิด port 80')); }
    catch { rows.push(R('HTTP (port 80)', 'เชื่อมต่อไม่ได้ (ปิด port 80)', true)); }
  }
  if (want('HTTPS')) {
    try { const r = await get(`https://${q}/`); rows.push(R('HTTPS (port 443)', `HTTP ${r.status}${r.redirected ? ` (ปลายทาง ${r.url})` : ''}`, r.status < 500)); }
    catch (e) { rows.push(R('HTTPS (port 443)', 'เชื่อมต่อไม่ได้ หรือ certificate ไม่ถูกต้อง', false)); }
  }
  return rows;
}

async function runLookup(q, type, selector) {
  const ip = isIp(q);
  const want = (t) => type === 'ALL' || type === t;
  const groups = [];
  const dns = [];
  if (ip) { if (want('PTR') && !q.includes(':')) dns.push(R('PTR', (await dq(ptrName(q), 'PTR')).join('\n'))); }
  else await Promise.all(RECORDS.filter(want).map(async (t) => dns.push(R(t === 'TLSA' ? 'TLSA (_443._tcp)' : t, (await dq(t === 'TLSA' ? `_443._tcp.${q}` : q, t)).map((x) => (t === 'TXT' ? txtJoin(x) : x)).join('\n')))));
  dns.sort((a, b) => RECORDS.indexOf(a.label.split(' ')[0]) - RECORDS.indexOf(b.label.split(' ')[0]));
  if (!ip && want('CAA')) { const c = analyzeCaa(await dq(q, 'CAA')); dns.push(R('CAA (วิเคราะห์)', c.value, c.ok, c.fix)); }
  if (!ip && want('DNSSEC')) { const s = await dnssec(q); dns.push(R('DNSSEC', s === null ? 'ตรวจไม่ได้' : s ? 'เปิดแล้ว (validate ผ่าน)' : 'ไม่ได้เปิด', s, s === false ? 'เปิด DNSSEC ที่ DNS hosting แล้วเพิ่ม DS record ที่ผู้รับจดโดเมน' : null)); }
  const [mail, ips, web, whois] = await Promise.all([
    ip ? [] : mailRows(q, want, selector),
    ipRows(ip ? [q] : await dq(q, 'A'), want),
    webRows(q, want),
    want('WHOIS') ? whoisRows(q) : [],
  ]);
  if (dns.length) groups.push({ title: 'DNS Records', rows: dns });
  if (mail.length) groups.push({ title: 'ความปลอดภัยอีเมล (SPF, DMARC, DKIM, BIMI, MTA-STS, TLSRPT)', rows: mail });
  if (ips.length) groups.push({ title: 'IP: ASN / IP block / Blacklist', rows: ips });
  if (web.length) groups.push({ title: 'เว็บ: HTTP / HTTPS', rows: web });
  if (whois.length) groups.push({ title: 'Whois (RDAP)', rows: whois });
  if (!ip && want('TYPO')) groups.push({ title: 'โดเมนคล้าย (เฝ้าระวัง phishing)', rows: await typoRows(q) });
  if (type === 'ALL') {
    if (await hostReady) {
      const mx = ip ? null : (await dq(q, 'MX')).map((m) => m.split(' ')[1]?.replace(/\.$/, '')).filter(Boolean)[0];
      groups.push({ title: 'ตรวจจากเครื่องนี้ (NetSec Host): Ping, Traceroute, TLS, SMTP, DNS server, Port', rows: await nativeRows(q, ip, mx, $('portOk').checked) });
    } else groups.push({ title: 'รายการที่ต้องติดตั้งโปรแกรมเสริม NetSec Host (ไม่บังคับ)', rows: NEEDS_SERVER.map((n) => R(n, 'Chrome extension ทำเองไม่ได้ ติดตั้ง NetSec Host (แท็บ Network Tools) เพื่อตรวจรายการนี้')) });
  }
  return groups;
}

$('lookup').onclick = async () => {
  const raw = $('q').value.trim();
  const q = /^https?:\/\//.test(raw) ? new URL(raw).hostname : raw;
  const out = $('lookupOut');
  if (!q) return;
  out.textContent = 'กำลังค้นหา...';
  $('lookupReport').hidden = true;
  const type = $('qtype').value;
  const groups = await runLookup(q, type, $('dkimSel').value.trim());
  lookup = { q, type, checkedAt: new Date().toISOString(), groups };
  out.replaceChildren(...groups.flatMap((g) => section(g.title, g.rows.map((r) => row(r.label, r.ok, r.value)))));
  $('lookupReport').hidden = false;
};

$('lookupReport').onclick = async () => {
  await chrome.storage.session.set({ lookup: { ...lookup, subnet: subnetResult } });
  chrome.tabs.create({ url: 'lookup.html' });
};

inspect();
