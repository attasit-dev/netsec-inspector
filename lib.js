// Pure logic (no chrome.* calls) so it can be unit-tested in Node.

import { NCSA_TOPICS, NCSA_EXEMPT } from './ncsa-data.js';

export function gradeHeaders(url, h) {
  const https = url.startsWith('https://');
  const hsts = h['strict-transport-security'] || '';
  const maxAge = Number((hsts.match(/max-age=(\d+)/i) || [])[1] || 0);
  const csp = h['content-security-policy'] || '';
  const xfo = h['x-frame-options'] || '';
  const checks = [
    { name: 'HTTPS', fix: "ติดตั้ง TLS certificate (เช่น Let's Encrypt) และ redirect HTTP ไป HTTPS ทั้งหมด", ok: https, weight: 25, note: https ? 'เชื่อมต่อแบบเข้ารหัส' : 'ไม่เข้ารหัส ข้อมูลถูกดักได้' },
    { name: 'HSTS', fix: "เพิ่ม header Strict-Transport-Security: max-age=31536000; includeSubDomains", ok: https && maxAge >= 15552000, weight: 15,
      note: hsts ? `max-age=${maxAge}${maxAge < 15552000 ? ' (ควร ≥ 180 วัน)' : ''}` : 'ไม่มี Strict-Transport-Security' },
    { name: 'CSP', fix: "กำหนด Content-Security-Policy เริ่มจาก default-src 'self' และเลิกใช้ unsafe-inline/unsafe-eval", ok: !!csp && !/unsafe-inline|unsafe-eval|\*(?![.\w])/.test(csp), weight: 20,
      note: !csp ? 'ไม่มี Content-Security-Policy' : /unsafe-inline|unsafe-eval/.test(csp) ? 'มี unsafe-inline/unsafe-eval' : /\*(?![.\w])/.test(csp) ? 'มี wildcard *' : 'ตั้งค่าแล้ว' },
    { name: 'Clickjacking', fix: "เพิ่ม X-Frame-Options: DENY หรือ CSP frame-ancestors 'self'", ok: /deny|sameorigin/i.test(xfo) || /frame-ancestors/i.test(csp), weight: 10,
      note: xfo || (/frame-ancestors/i.test(csp) ? 'CSP frame-ancestors' : 'ไม่มี X-Frame-Options / frame-ancestors') },
    { name: 'X-Content-Type-Options', fix: "เพิ่ม X-Content-Type-Options: nosniff", ok: /nosniff/i.test(h['x-content-type-options'] || ''), weight: 10,
      note: h['x-content-type-options'] || 'ไม่มี nosniff' },
    { name: 'Referrer-Policy', fix: "เพิ่ม Referrer-Policy: strict-origin-when-cross-origin", ok: !!h['referrer-policy'] && !/unsafe-url/i.test(h['referrer-policy']), weight: 5,
      note: h['referrer-policy'] || 'ไม่มี' },
    { name: 'Permissions-Policy', fix: "เพิ่ม Permissions-Policy ปิดสิ่งที่ไม่ใช้ เช่น camera=(), microphone=(), geolocation=()", ok: !!h['permissions-policy'], weight: 5, note: h['permissions-policy'] ? 'ตั้งค่าแล้ว' : 'ไม่มี' },
    { name: 'ซ่อนเวอร์ชัน Server', fix: "ปิดการแสดงเวอร์ชัน เช่น nginx: server_tokens off; Apache: ServerTokens Prod; PHP: expose_php = Off", ok: !/\d/.test((h['server'] || '') + (h['x-powered-by'] || '')), weight: 10,
      note: [h['server'], h['x-powered-by']].filter(Boolean).join(' / ') || 'ไม่เปิดเผย' },
  ];
  const score = checks.reduce((s, c) => s + (c.ok ? c.weight : 0), 0);
  return { checks, score, grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F' };
}

// cookies: objects shaped like chrome.cookies.Cookie
export const COOKIE_FIX = {
  'ไม่มี Secure': 'เพิ่ม Secure ให้ส่ง cookie เฉพาะผ่าน HTTPS',
  'ไม่มี HttpOnly': 'เพิ่ม HttpOnly ให้ cookie ที่เก็บ session หรือ token กัน JavaScript อ่าน (ลดผลกระทบจาก XSS)',
  'SameSite=None': 'ตั้ง SameSite=Lax (หรือ Strict สำหรับ session) กัน CSRF ใช้ None เฉพาะ cookie ที่ต้องส่งข้ามเว็บจริง',
};

// HttpOnly matters only for session/auth cookies; analytics cookies are set by JavaScript and can't have it.
const SENSITIVE = /sess|sid|auth|token|login|jwt|remember/i;
const JS_READABLE = /xsrf|csrf/i;

// cookies: objects shaped like chrome.cookies.Cookie
export function cookieIssues(cookies, https) {
  return cookies.map((c) => {
    const issues = [];
    if (https && !c.secure) issues.push('ไม่มี Secure');
    if (!c.httpOnly && SENSITIVE.test(c.name) && !JS_READABLE.test(c.name)) issues.push('ไม่มี HttpOnly');
    if (c.sameSite === 'no_restriction') issues.push('SameSite=None'); // unspecified = browser default Lax
    return { name: c.name, domain: c.domain, issues, fixes: issues.map((i) => COOKIE_FIX[i]) };
  }).sort((a, b) => b.issues.length - a.issues.length);
}

const ip2n = (ip) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
const n2ip = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

export function subnet(cidr) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(cidr.trim());
  if (!m || m[1].split('.').some((o) => +o > 255) || (m[2] && +m[2] > 32)) throw new Error('รูปแบบไม่ถูกต้อง เช่น 192.168.1.10/24');
  const bits = m[2] === undefined ? 32 : +m[2];
  const size = 2 ** (32 - bits);
  const net = Math.floor(ip2n(m[1]) / size) * size;
  const bc = net + size - 1;
  const hosts = bits >= 31 ? size : size - 2;
  return {
    network: `${n2ip(net)}/${bits}`,
    netmask: n2ip(2 ** 32 - size),
    wildcard: n2ip(size - 1),
    broadcast: n2ip(bc),
    first: n2ip(bits >= 31 ? net : net + 1),
    last: n2ip(bits >= 31 ? bc : bc - 1),
    hosts,
  };
}

// --- มาตรฐานการรักษาความมั่นคงปลอดภัยสำหรับเว็บไซต์ พ.ศ. 2568 (สกมช.) ---

const WAFS = [
  ['Cloudflare', (h, c) => 'cf-ray' in h || /cloudflare/i.test(h.server || '')],
  ['Akamai', (h) => /akamai/i.test(h.server || '') || 'x-akamai-transformed' in h || 'akamai-grn' in h],
  ['Imperva / Incapsula', (h, c) => 'x-iinfo' in h || /incapsula|imperva/i.test(h['x-cdn'] || '') || c.some((n) => /^(incap_ses|visid_incap)/.test(n))],
  ['F5 BIG-IP', (h, c) => /big-?ip/i.test(h.server || '') || c.some((n) => /^(BIGipServer|TS01)/.test(n))],
  ['FortiWeb', (h, c) => c.some((n) => /^FORTIWAFSID/i.test(n))],
  ['Sucuri', (h) => 'x-sucuri-id' in h],
  ['AWS WAF / CloudFront', (h, c) => c.some((n) => /^aws-waf-token/.test(n))],
  ['Azure Front Door', (h) => 'x-azure-ref' in h],
];
export const detectWaf = (h, cookieNames = []) => WAFS.find(([, test]) => test(h, cookieNames))?.[0] || null;

export function detectCms(html, h) {
  const gen = (html.match(/<meta[^>]+name=["']generator["'][^>]*content=["']([^"']+)/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]*name=["']generator["']/i) || [])[1] || h['x-generator'] || '';
  const ver = (gen.match(/\d+(\.\d+)+/) || [])[0] || null;
  if (/wordpress/i.test(gen) || /\/wp-(content|includes)\//.test(html)) return { name: 'WordPress', version: ver, loginPath: '/wp-login.php', loginMark: 'user_login' };
  if (/joomla/i.test(gen)) return { name: 'Joomla', version: ver, loginPath: '/administrator/', loginMark: 'mod-login' };
  if (/drupal/i.test(gen) || 'x-drupal-cache' in h || /drupal-settings-json/.test(html)) return { name: 'Drupal', version: ver, loginPath: '/user/login', loginMark: 'user-login' };
  return gen ? { name: gen, version: ver, loginPath: null } : null;
}

// facts: { keepAlive: seconds|null, https, port80: 'closed'|'redirect'|'open'|null, dnssec: true|false|null, cms, loginExposed: true|false|null, waf }
export function ncsaChecks(f) {
  return [
    { id: 'https', name: 'ใช้ HTTPS', ok: f.https, note: f.https ? 'เข้ารหัส' : 'ไม่เข้ารหัส',
      fix: 'ติดตั้ง TLS certificate และให้บริการผ่าน HTTPS (TLS 1.3) เท่านั้น' },
    { id: 'port80', name: 'ปิด port 80 (HTTP)', ok: f.port80 === null ? null : f.port80 !== 'open',
      note: { closed: 'ปิดแล้ว', redirect: 'เปิดอยู่แต่ redirect ไป HTTPS', open: 'ให้บริการแบบไม่เข้ารหัส' }[f.port80] || 'ตรวจไม่ได้ (เชื่อมต่อไม่สำเร็จ ไม่รู้ว่าปิดหรือเครือข่าย/DNS มีปัญหา ติดตั้ง NetSec Host เพื่อตรวจ port จริง)',
      fix: 'ปิด port 80 ที่ firewall (Deny by Default) หรืออย่างน้อย redirect ทุก request ไป HTTPS' },
    { id: 'dnssec', name: 'DNSSEC', ok: f.dnssec, note: f.dnssec === null ? 'ตรวจไม่ได้' : f.dnssec ? 'ผ่านการ validate' : 'ไม่ได้เปิด',
      fix: 'เปิด DNSSEC ที่ DNS hosting แล้วเพิ่ม DS record ที่ผู้ให้บริการโดเมน (.th ทำผ่าน THNIC)' },
    { id: 'cms', name: 'ไม่เปิดเผยเวอร์ชัน CMS', ok: !f.cms ? null : !f.cms.version,
      note: !f.cms ? 'ไม่พบ CMS' : f.cms.version ? `${f.cms.name} ${f.cms.version} (ตรวจว่าเป็นเวอร์ชันล่าสุด)` : f.cms.name,
      fix: 'อัปเดต CMS และ plugin เป็นเวอร์ชันล่าสุด และเอา meta generator ออก' },
    { id: 'login', name: 'ซ่อนหน้า login ผู้ดูแล', ok: f.loginExposed === null ? null : !f.loginExposed,
      note: f.loginExposed ? `เข้าถึงได้ที่ ${f.cms.loginPath}` : f.loginExposed === false ? 'ไม่พบหน้า login ที่ path มาตรฐาน' : 'ไม่ได้ตรวจ',
      fix: 'ย้ายหรือจำกัดหน้า login ให้เข้าได้เฉพาะ IP/VPN ขององค์กร และใช้ MFA' },
    { id: 'keepalive', name: 'keep-alive ≤ 10 วินาที', ok: f.keepAlive == null ? null : f.keepAlive <= 10,
      note: f.keepAlive == null ? 'ไม่พบ header Keep-Alive (HTTP/2 ไม่ใช้)' : `timeout=${f.keepAlive}`,
      fix: 'ตั้ง keep-alive timeout ไม่เกิน 10 วินาที เช่น nginx: keepalive_timeout 10; Apache: KeepAliveTimeout 5' },
    { id: 'waf', name: 'มี WAF', ok: f.waf ? true : null, note: f.waf || 'ไม่พบจาก header (อาจมี WAF ที่ไม่เปิดเผยตัว)',
      fix: 'ติดตั้ง Web Application Firewall หน้าเว็บไซต์' },
  ];
}

// มาตรฐาน สกมช. 2568 หัวข้อ 5-6: ข้อกำหนด 32 ข้อ (2 ระดับ) และข้อเสนอแนะย่อย (3 ระดับ) ตามแบบ ค1 ส่วนที่ 3 (ncsa-data.js)
// id: ข้อกำหนด = เลขข้อ เช่น '6.2.6', ข้อเสนอแนะ = '6.2.6#0'; when: ใช้เฉพาะหน่วยงานประเภทนั้น
// auto: ผลตรวจอัตโนมัติที่ใช้เป็นหลักฐานของข้อนั้น (ผลตรวจผ่านไม่ได้แปลว่าทำครบทั้งข้อ จึงให้ผู้ดูแลยืนยันเอง)
const AUTO = { '5.6.2': ['impact'], '6.2.3#0': ['waf'], '6.2.6#0': ['headers', 'hidever', 'keepalive'], '6.2.6#2': ['cms', 'login'],
  '6.2.7#2': ['dnssec'], '6.2.7#3': ['https', 'tls'], '6.2.8': ['port80', 'ports', 'waf'] };
export const NCSA_STD = NCSA_TOPICS.flatMap((t) => t.groups.flatMap((g) => g.reqs.flatMap((r) => [
  { sec: r.code, id: r.code, text: r.req, kind: 'req', when: r.cond || undefined, group: g.title, auto: AUTO[r.code] },
  ...r.recs.map((text, i) => ({ sec: `${r.code} (${i + 1})`, id: `${r.code}#${i}`, parent: r.code, idx: i, text, kind: 'rec', when: r.cond || undefined, auto: AUTO[`${r.code}#${i}`] })),
])));

export const ST_REQ = ['ดำเนินการแล้ว', 'ยังต้องปรับปรุง'];
const TODO = (v) => v === 'ยังต้องปรับปรุง' || v === 'ต้องปรับปรุง'; // older saves used the short wording
export const ST_REC = ['ดำเนินการแล้ว', 'อยู่ระหว่างดำเนินการ', 'ยังไม่ได้ดำเนินการ'];
export const LEVELS = ['ต่ำ', 'กลาง', 'สูง'];

// info.type: gov | regulator | cii | private, info.purpose: list incl. 'tx', info.hosting: cloud | onprem | hosting | other
// conditions follow the NCSA online form; a field not filled in yet keeps the item (safer to show than to hide)
export function applies(item, info = {}) {
  const t = info.type, p = [].concat(info.purpose || []);
  return ({ cii: !t || t === 'cii', gov: !t || t === 'gov', govcii: !t || t === 'gov' || t === 'cii', etxn: !p.length || p.includes('tx'),
    cloud: !info.hosting || info.hosting === 'cloud' })[item.when] ?? true;
}

// ระดับผลกระทบรวม = สูงสุดของทุกช่อง (ตาราง ค5); null ถ้ายังไม่ได้ประเมินครบ
export function overallLevel(impact = {}, cells = 12) {
  const v = Object.values(impact).filter((x) => LEVELS.includes(x));
  return v.length < cells ? null : LEVELS[Math.max(...v.map((x) => LEVELS.indexOf(x)))];
}

// ข้อที่เกี่ยวข้องกับหน่วยงาน พร้อมสถานะยกเว้นตามตาราง ค6 (ยังแสดงและกรอกได้ แต่ไม่นับคะแนน)
export function ncsaItems(info, level) {
  const ex = (code) => (level && level !== 'สูง' && NCSA_EXEMPT[code]?.[level]) || {};
  return NCSA_STD.filter((it) => applies(it, info)).map((it) => {
    const e = ex(it.parent || it.id);
    return { ...it, exempt: !!e.whole || (it.kind === 'rec' && !!e.recs?.includes(it.idx)), note: it.kind === 'req' ? e.note || (e.recs ? 'ข้อเสนอแนะบางข้อได้รับการยกเว้นตามตาราง ค6' : '') : '' };
  });
}
// ข้อกำหนดที่ต้องปฏิบัติ (ไม่รวมข้อที่ได้รับยกเว้น)
export const requiredItems = (info, level) => ncsaItems(info, level).filter((i) => i.kind === 'req' && !i.exempt);

// ความสอดคล้อง = ข้อกำหนดที่ดำเนินการแล้ว / ข้อกำหนดที่ต้องปฏิบัติ (เหมือนแบบประเมินออนไลน์ของ สกมช.)
export function ncsaScore(items, status) {
  const req = items.filter((i) => i.kind === 'req' && !i.exempt);
  const rec = items.filter((i) => i.kind === 'rec' && !i.exempt);
  const done = req.filter((i) => status[i.id] === 'ดำเนินการแล้ว').length;
  return { done, total: req.length, pct: req.length ? Math.round((done / req.length) * 100) : 0, todo: req.filter((i) => TODO(status[i.id])),
    assessed: req.filter((i) => status[i.id]).length, exempt: items.filter((i) => i.exempt).length,
    recDone: rec.filter((i) => status[i.id] === 'ดำเนินการแล้ว').length, recProg: rec.filter((i) => status[i.id] === 'อยู่ระหว่างดำเนินการ').length,
    recTodo: rec.filter((i) => status[i.id] === 'ยังไม่ได้ดำเนินการ').length, recTotal: rec.length };
}

// --- DNS / Whois ---

export const isIp = (q) => /^\d{1,3}(\.\d{1,3}){3}$/.test(q) || q.includes(':');
export const ptrName = (ip) => ip.split('.').reverse().join('.') + '.in-addr.arpa';

// RDAP JSON -> label/value rows (Thai labels) for display and report
export function summarizeRdap(j) {
  const ev = (a) => j.events?.find((e) => e.eventAction === a)?.eventDate?.slice(0, 10);
  const ent = (role) => j.entities?.find((e) => e.roles?.includes(role));
  const fn = (e) => e?.vcardArray?.[1]?.find((v) => v[0] === 'fn')?.[3];
  return [
    ['ชื่อ', j.ldhName || j.name],
    ['Handle', j.handle],
    ['Registrar', fn(ent('registrar'))],
    ['ผู้ถือครอง', fn(ent('registrant'))],
    ['ช่วง IP', j.startAddress && `${j.startAddress} - ${j.endAddress}`],
    ['ประเทศ', j.country],
    ['สถานะ', j.status?.join(', ')],
    ['วันที่จดทะเบียน', ev('registration')],
    ['วันหมดอายุ', ev('expiration')],
    ['แก้ไขล่าสุด', ev('last changed')],
    ['Name servers', j.nameservers?.map((n) => n.ldhName.toLowerCase()).join(', ')],
    ['Abuse contact', ent('abuse')?.vcardArray?.[1]?.find((v) => v[0] === 'email')?.[3]],
  ].filter(([, v]) => v);
}

// Set-Cookie values can be live session tokens: keep the name and the first 4 characters only.
export const maskCookies = (v) => v.split('\n').map((c) => c.replace(/^([^=;]+)=([^;]*)/, (_, n, val) => `${n}=${val ? val.slice(0, 4) + '…(ซ่อน)' : ''}`)).join('\n');

export const keepAliveSeconds = (h) => { const m = /timeout=(\d+)/i.exec(h['keep-alive'] || ''); return m ? +m[1] : null; };

// --- Email / IP reputation (MXToolbox-style) ---

// dns.google returns TXT strings with quotes when split into chunks
export const txtJoin = (s) => s.replace(/^"|"$/g, '').replace(/"\s*"/g, '');

export function analyzeSpf(txts) {
  const spf = txts.map(txtJoin).filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (!spf.length) return { ok: false, value: 'ไม่พบ SPF record', fix: 'เพิ่ม TXT record เช่น v=spf1 include:<ผู้ให้บริการอีเมล> -all' };
  if (spf.length > 1) return { ok: false, value: spf.join('\n'), fix: 'มี SPF ได้เพียง 1 record รวมเป็น record เดียว' };
  const all = (spf[0].match(/[-~?+]?all\b/i) || [''])[0];
  const lookups = (spf[0].match(/\b(include|a|mx|ptr|exists|redirect)[:=\s]/gi) || []).length;
  const ok = /^[-~]all$/i.test(all) && lookups <= 10;
  return { ok, value: spf[0], fix: ok ? null : lookups > 10 ? `DNS lookup ${lookups} ครั้ง เกิน 10 ครั้ง ลด include` : 'ลงท้ายด้วย -all (หรือ ~all) ห้ามใช้ +all หรือไม่ระบุ' };
}

export function analyzeDmarc(txts) {
  const rec = txts.map(txtJoin).find((t) => /^v=DMARC1/i.test(t));
  if (!rec) return { ok: false, value: 'ไม่พบ DMARC record', fix: 'เพิ่ม TXT ที่ _dmarc เช่น v=DMARC1; p=quarantine; rua=mailto:dmarc@<โดเมน>' };
  const p = (rec.match(/;\s*p=(\w+)/i) || [])[1]?.toLowerCase();
  const ok = p === 'quarantine' || p === 'reject';
  return { ok, value: rec, fix: ok ? null : 'ตั้ง policy เป็น p=quarantine หรือ p=reject (p=none แค่เฝ้าดู ไม่ป้องกัน)' };
}

// first TXT that starts with prefix (BIMI, MTA-STS, TLSRPT, DKIM)
export const findTxt = (txts, re) => txts.map(txtJoin).find((t) => re.test(t)) || null;

export const reverseIp = (ip) => ip.split('.').reverse().join('.');

// Team Cymru: "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
export function parseCymru(txt) {
  const [asn, prefix, cc, rir, date] = txtJoin(txt).split('|').map((x) => x.trim());
  return { asn, prefix, cc, rir, date };
}

// DNSBL answers: none = not listed, 127.0.0.x = listed, 127.255.255.x = query refused (e.g. public resolver)
export function dnsblStatus(answers) {
  if (!answers.length) return { ok: true, value: 'ไม่พบในรายการ' };
  if (answers.every((a) => a.startsWith('127.255.255.'))) return { ok: null, value: `ตรวจไม่ได้ (ผู้ให้บริการปฏิเสธ resolver สาธารณะ: ${answers[0]})` };
  return { ok: false, value: `อยู่ในรายการ (${answers.join(', ')})` };
}

// Only lists whose published terms allow free use with no key/registration and no commercial ban (checked 2026-12-17).
// Dropped: Spamhaus (no public resolvers), Barracuda (registration), UCEPROTECT (manual only), SpamCop/PSBL (no written terms found),
// SpamRATS (key, non-commercial, no free DNS), SURBL (no embedding in products), Abusix (key), Mailspike (non-commercial).
export const DNSBLS = ['dnsbl.dronebl.org', 'all.s5h.net', 'bl.0spam.org', 'tor.dan.me.uk', 'torexit.dan.me.uk', 'bogons.cymru.com'];
// Lists that describe the IP rather than flag abuse: [label, advice when listed]
export const DNSBL_INFO = {
  'tor.dan.me.uk': ['Tor node', 'IP นี้เป็น Tor node หากไม่ได้ตั้งใจให้บริการ Tor ให้ตรวจสอบเครื่อง'],
  'torexit.dan.me.uk': ['Tor exit node', 'IP นี้เป็นทางออกของ Tor หากไม่ได้ตั้งใจให้บริการ Tor ให้ตรวจสอบเครื่อง'],
  'bogons.cymru.com': ['Bogon (IP ที่ยังไม่ได้จัดสรร)', 'IP นี้ไม่ควรปรากฏบนอินเทอร์เน็ต ตรวจสอบการตั้งค่า DNS / routing'],
};
export const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'dkim', 'mail', 's1', 's2'];

// --- Fix plan for the internal (team) report ---

// [header name, recommended value] for each OWASP check that is fixed by one response header
const HEADER_FIX = {
  HSTS: ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains'],
  CSP: ['Content-Security-Policy', "default-src 'self'; frame-ancestors 'self'; object-src 'none'"],
  Clickjacking: ['X-Frame-Options', 'SAMEORIGIN'],
  'X-Content-Type-Options': ['X-Content-Type-Options', 'nosniff'],
  'Referrer-Policy': ['Referrer-Policy', 'strict-origin-when-cross-origin'],
  'Permissions-Policy': ['Permissions-Policy', 'camera=(), microphone=(), geolocation=()'],
};
const PRIORITY = { HTTPS: 1, HSTS: 2, CSP: 2, Clickjacking: 2, 'X-Content-Type-Options': 3, 'Referrer-Policy': 3, 'Permissions-Policy': 3, 'ซ่อนเวอร์ชัน Server': 3,
  https: 1, cms: 1, login: 1, port80: 2, dnssec: 2, waf: 2, keepalive: 3 };
export const PRI_LABEL = { 1: 'สูง', 2: 'กลาง', 3: 'ต่ำ' };

export function headerConfig(name, value) {
  return [
    `nginx (server block): add_header ${name} "${value}" always;`,
    `Apache (.htaccess / VirtualHost): Header always set ${name} "${value}"`,
    `IIS (web.config > system.webServer > httpProtocol > customHeaders): <add name="${name}" value="${value.replace(/"/g, '&quot;')}" />`,
    `Laravel (middleware): $response->headers->set('${name}', "${value}");`,
  ].join('\n');
}

// Rows sorted by priority: { pri, item, problem, how, verify }
export function fixPlan(r) {
  const host = new URL(r.url).hostname;
  const rows = [];
  for (const c of r.checks.filter((x) => !x.ok)) {
    const hf = HEADER_FIX[c.name];
    rows.push({ pri: PRIORITY[c.name] || 3, item: c.name, problem: c.note,
      how: hf ? `เพิ่ม header ${hf[0]}: ${hf[1]}\n${headerConfig(...hf)}` : c.fix,
      verify: hf ? `curl -sI https://${host}/ | grep -i ${hf[0].toLowerCase()}` : `curl -sI https://${host}/` });
  }
  const bad = r.cookies.filter((c) => c.issues.length);
  const sess = bad.filter((c) => SENSITIVE.test(c.name));
  if (sess.length) rows.push({ pri: 1, item: 'Cookie session / token', problem: sess.map((c) => `${c.name}: ${c.issues.join(', ')}`).join('\n'),
    how: 'ตั้งค่า Secure; HttpOnly; SameSite=Lax ที่ระบบที่สร้าง cookie (ดูตัวอย่างในหัวข้อ 4) เช่น Laravel: SESSION_SECURE_COOKIE=true ใน .env',
    verify: `curl -sI https://${host}/ | grep -i set-cookie` });
  const other = bad.filter((c) => !SENSITIVE.test(c.name));
  if (other.length) rows.push({ pri: 3, item: `Cookie อื่น ${other.length} ตัว (เช่น analytics)`, problem: [...new Set(other.flatMap((c) => c.issues))].join(', '),
    how: 'cookie ที่สร้างด้วย JavaScript (เช่น Google Analytics, Facebook Pixel) ตั้งค่า cookie_flags: "SameSite=Lax;Secure" ในโค้ด tracking หรือที่ Tag Manager',
    verify: 'เปิด DevTools > Application > Cookies ดูคอลัมน์ Secure' });
  for (const c of (r.ncsa || []).filter((x) => x.ok === false && !['https'].includes(x.id))) {
    rows.push({ pri: PRIORITY[c.id] || 3, item: `สกมช.: ${c.name}`, problem: c.note, how: c.fix,
      verify: c.id === 'dnssec' ? `dig +dnssec ${host} (ต้องเห็น flag ad) หรือ https://dnsviz.net/d/${host}/dnssec/` : 'กดตรวจใหม่ใน NetSec Inspector' });
  }
  const PAGE_PRI = { 'tls-ver': 1, 'tls-cert': 1, 'tls-chain': 2, cors: 1, form: 1, mixed: 2, 'csp-script': 2, sri: 3, 'csp-object': 3, 'csp-base': 3, 'csp-frame': 3, csp: 2 };
  for (const c of (r.page || []).filter((x) => x.ok === false && !(x.id === 'csp' && r.checks.some((k) => k.name === 'CSP' && !k.ok))))
    rows.push({ pri: PAGE_PRI[c.id] || 3, item: c.name, problem: c.note, how: c.fix, verify: 'กดตรวจใหม่ใน NetSec Inspector' });
  for (const v of (r.vulns || []).filter((x) => x.ids.length))
    rows.push({ pri: 1, item: `ช่องโหว่ ${v.name} ${v.version}`, problem: `${v.ids.length} รายการ: ${v.ids.slice(0, 8).join(', ')}${v.ids.length > 8 ? ' …' : ''}`,
      how: `อัปเดต ${v.name} เป็นเวอร์ชันล่าสุด (ดูรายละเอียดที่ https://osv.dev/list?q=${v.name}&ecosystem=npm) แล้วทดสอบหน้าเว็บ`, verify: 'กดตรวจใหม่ใน NetSec Inspector' });
  for (const c of (r.exposure || []).filter((x) => x.ok === false))
    rows.push({ pri: c.id === 'securitytxt' ? 3 : 1, item: c.name, problem: c.note, how: c.fix, verify: c.id === 'ports' ? `PowerShell: Test-NetConnection ${host} -Port 80 (ต้องได้ TcpTestSucceeded: False) หรือ nmap -Pn ${host}` : c.id === 'securitytxt' ? `curl https://${host}/.well-known/security.txt` : `curl -sI https://${host}${c.path || ''} (ต้องได้ 403 หรือ 404)` });
  return rows.sort((a, b) => a.pri - b.pri);
}

// Fix plan for the internal DNS / Whois report, from the lookup groups. Rows: { pri, item, problem, how, verify }
export function dnsFixPlan(groups, q, now = Date.now()) {
  const rows = [];
  const all = groups.flatMap((g) => g.rows);
  const find = (label) => all.find((r) => r.label === label);
  const add = (pri, item, problem, how, verify) => rows.push({ pri, item, problem, how, verify });
  const spf = find('SPF'), dmarc = find('DMARC'), dkim = find('DKIM'), caa = find('CAA'), sec = find('DNSSEC');
  if (sec?.ok === false) add(2, 'DNSSEC', 'ยังไม่ได้เปิด DNSSEC', 'เปิด DNSSEC (sign zone) ที่ผู้ให้บริการ DNS แล้วนำ DS record ไปเพิ่มที่ผู้รับจดโดเมน (.th ทำผ่าน THNIC)', `dig +dnssec ${q} (ต้องเห็น flag ad) หรือ https://dnsviz.net/d/${q}/dnssec/`);
  if (spf?.ok === false) add(1, 'SPF', spf.value, spf.fix, `dig TXT ${q} +short`);
  else if (spf && /~all/.test(spf.value)) add(3, 'SPF', 'ใช้ ~all (softfail) อีเมลปลอมยังอาจผ่าน', `เมื่อแน่ใจว่าใส่ server ที่ส่งอีเมลครบแล้ว เปลี่ยนเป็น -all\n${q}. TXT "${spf.value.replace('~all', '-all')}"`, `dig TXT ${q} +short`);
  if (dmarc?.ok === false) add(1, 'DMARC', dmarc.value, `${dmarc.fix}\n_dmarc.${q}. TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@${q}"`, `dig TXT _dmarc.${q} +short`);
  else if (dmarc && /p=quarantine/i.test(dmarc.value)) add(3, 'DMARC', 'p=quarantine (อีเมลปลอมเข้า junk)', 'เมื่อดูรายงาน rua แล้วไม่มีอีเมลจริงถูกกัก เปลี่ยนเป็น p=reject', `dig TXT _dmarc.${q} +short`);
  if (dkim && dkim.ok !== true) add(2, 'DKIM', dkim.value, `${dkim.fix || ''}\nเปิด DKIM ที่ระบบอีเมล (เช่น Microsoft 365: Defender > Email authentication > DKIM, Google Workspace: Admin > Apps > Gmail > Authenticate email) แล้วเพิ่ม record ที่ระบบให้มา`.trim(), `dig TXT <selector>._domainkey.${q} +short`);
  if (caa && caa.value === '-') add(2, 'CAA', 'ไม่ได้กำหนดว่า CA ใดออก certificate ให้โดเมนได้', `เพิ่ม CAA ระบุ CA ที่ใช้จริง เช่น\n${q}. CAA 0 issue "letsencrypt.org"\n${q}. CAA 0 issue "digicert.com"\n${q}. CAA 0 iodef "mailto:security@${q}"`, `dig CAA ${q} +short`);
  const sts = find('MTA-STS');
  if (sts && sts.ok !== true) add(3, 'MTA-STS', sts.value.split('\n')[0], `_mta-sts.${q}. TXT "v=STSv1; id=${new Date(now).toISOString().slice(0, 10).replace(/-/g, '')}"\nไฟล์ https://mta-sts.${q}/.well-known/mta-sts.txt:\nversion: STSv1\nmode: testing\nmx: ${(find('MX')?.value || '').split('\n').map((m) => m.split(' ')[1]?.replace(/\.$/, '')).filter(Boolean).join('\nmx: ') || '<MX host>'}\nmax_age: 86400\n(ทดสอบแล้วค่อยเปลี่ยน mode: enforce)`, `dig TXT _mta-sts.${q} +short`);
  const tls = find('TLSRPT');
  if (tls && tls.ok !== true) add(3, 'TLSRPT', tls.value, `_smtp._tls.${q}. TXT "v=TLSRPTv1; rua=mailto:tlsrpt@${q}"`, `dig TXT _smtp._tls.${q} +short`);
  for (const r of all.filter((x) => x.ok === false && /^อยู่ในรายการ/.test(x.value)))
    add(1, `Blacklist: ${r.label}`, r.value, r.label.includes(' - ') ? r.fix : `${r.fix}\nขอถอดชื่อที่เว็บไซต์ของ ${r.label.split(' ')[0]}`, `ค้นใหม่ใน NetSec Inspector (ประเภท BLACKLIST)`);
  const http = find('HTTP (port 80)'), https = find('HTTPS (port 443)');
  if (https?.ok === false) add(1, 'HTTPS', https.value, 'ตรวจ certificate (หมดอายุ / ชื่อไม่ตรง / chain ไม่ครบ) และให้เว็บตอบที่ port 443', `curl -vI https://${q}/`);
  if (http?.ok === false) add(2, 'HTTP', http.value, 'redirect ทุก request จาก http ไป https (301) หรือปิด port 80', `curl -sI http://${q}/`);
  const caaD = all.find((r) => r.label === 'CAA (วิเคราะห์)');
  if (caaD?.fix) add(3, 'CAA iodef', 'ไม่ได้ตั้งช่องทางแจ้งเตือน', `${q}. CAA 0 iodef "mailto:security@${q}"`, `dig CAA ${q} +short`);
  const dane = all.find((r) => r.label.startsWith('DANE'));
  if (dane && dane.ok !== true) add(3, 'DANE', dane.value, `เพิ่ม TLSA ที่ _25._tcp.<MX host> (ทำได้เมื่อ DNSSEC เปิดแล้ว และ mail server เป็นของเราเอง; ถ้าใช้ Microsoft 365 / Google ให้เปิดตามคู่มือผู้ให้บริการ)`, 'dig TLSA _25._tcp.<MX host> +short');
  // rows from the optional NetSec Host carry their own fix
  for (const r of all.filter((x) => x.native && x.ok === false && x.fix))
    add(/^(TLS|Certificate|TCP)/.test(r.label) ? 1 : 2, r.label, r.value.split('\n').slice(0, 3).join('\n'), r.fix, 'ค้นใหม่ใน NetSec Inspector (ต้องติดตั้ง NetSec Host)');
  const typo = all.filter((r) => r.label.startsWith('โดเมนคล้าย:'));
  if (typo.length) add(3, 'โดเมนคล้าย (phishing)', `พบ ${typo.length} โดเมนที่จดแล้ว: ${typo.slice(0, 10).map((r) => r.label.slice(12)).join(', ')}${typo.length > 10 ? ' …' : ''}`, 'ตรวจว่าเป็นของหน่วยงานหรือไม่ ถ้าไม่ใช่ เฝ้าระวังอีเมล/เว็บปลอม แจ้งผู้ใช้ และพิจารณาจดโดเมนที่สำคัญไว้เอง หรือแจ้ง registrar เมื่อพบการปลอม', 'ค้นใหม่ใน NetSec Inspector (ประเภท TYPO)');
  const exp = find('วันหมดอายุ');
  if (exp) {
    const days = Math.round((Date.parse(exp.value) - now) / 864e5);
    if (days < 60) add(1, 'อายุโดเมน', `หมดอายุ ${exp.value} (อีก ${days} วัน)`, 'ต่ออายุโดเมนกับผู้รับจด และเปิด auto-renew', 'ค้น WHOIS ใหม่');
  }
  return rows.sort((a, b) => a.pri - b.pri);
}

// --- Extra checks (page, CVE, exposure, lookalike domains, monitoring) ---

export async function pool(items, n, fn) {
  const out = []; let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); } }));
  return out;
}

const C = (id, name, ok, note, fix) => ({ id, name, ok, note, fix: ok === false ? fix : null });

// CSP weaknesses, one check per problem. csp = header value or ''.
export function analyzeCsp(csp) {
  if (!csp) return [C('csp', 'CSP', false, 'ไม่มี Content-Security-Policy', "เริ่มจาก Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' แล้วเพิ่มโดเมนที่ใช้จริง")];
  const d = Object.fromEntries(csp.split(';').map((x) => x.trim().split(/\s+/)).filter((x) => x[0]).map(([k, ...v]) => [k.toLowerCase(), v.join(' ')]));
  const script = d['script-src'] ?? d['default-src'];
  const out = [];
  out.push(C('csp-script', 'CSP: script-src', script == null ? false : !/'unsafe-inline'|'unsafe-eval'|(^|\s)(\*|https?:|data:)(\s|$)/.test(script),
    script == null ? 'ไม่มี script-src / default-src' : `script-src ${script}`,
    "ตัด 'unsafe-inline' / 'unsafe-eval' / * / https: / data: ออกจาก script-src ใช้ nonce หรือ hash แทน inline script"));
  out.push(C('csp-object', "CSP: object-src 'none'", /'none'/.test(d['object-src'] ?? d['default-src'] ?? ''), d['object-src'] ? `object-src ${d['object-src']}` : 'ไม่ได้กำหนด', "เพิ่ม object-src 'none'"));
  out.push(C('csp-base', 'CSP: base-uri', d['base-uri'] != null, d['base-uri'] ? `base-uri ${d['base-uri']}` : 'ไม่ได้กำหนด', "เพิ่ม base-uri 'self' กันการเปลี่ยน <base> เพื่อดึง script ปลอม"));
  out.push(C('csp-frame', 'CSP: frame-ancestors', d['frame-ancestors'] != null, d['frame-ancestors'] ? `frame-ancestors ${d['frame-ancestors']}` : 'ไม่ได้กำหนด', "เพิ่ม frame-ancestors 'self' (แทน X-Frame-Options)"));
  return out;
}

export function corsCheck(h) {
  const o = h['access-control-allow-origin'], cred = /true/i.test(h['access-control-allow-credentials'] || '');
  if (!o) return C('cors', 'CORS', true, 'ไม่ได้เปิด CORS ที่หน้านี้', null);
  return C('cors', 'CORS', !(o === '*' && cred) && o !== 'null', `Access-Control-Allow-Origin: ${o}${cred ? ' + Allow-Credentials: true' : ''}`,
    'อย่าใช้ * หรือ null คู่กับ credentials ให้ระบุ origin ที่อนุญาตเป็นรายชื่อ');
}

// Known front-end libraries: [npm name, regex on script URL capturing version]
export const LIBS = [
  ['jquery', /jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js|jquery\/(\d+\.\d+\.\d+)\//i],
  ['jquery-ui', /jquery-ui[.-]?(\d+\.\d+\.\d+)|jqueryui\/(\d+\.\d+\.\d+)\//i],
  ['bootstrap', /bootstrap[.-]?(\d+\.\d+\.\d+)|bootstrap@(\d+\.\d+\.\d+)|bootstrap\/(\d+\.\d+\.\d+)\//i],
  ['angular', /angular(?:js)?[.-]?(1\.\d+\.\d+)|angular\.js\/(1\.\d+\.\d+)\//i],
  ['lodash', /lodash[.-]?(\d+\.\d+\.\d+)|lodash@(\d+\.\d+\.\d+)|lodash\.js\/(\d+\.\d+\.\d+)\//i],
  ['moment', /moment[.-]?(\d+\.\d+\.\d+)|moment\.js\/(\d+\.\d+\.\d+)\//i],
  ['vue', /vue[.-]?(\d+\.\d+\.\d+)|vue@(\d+\.\d+\.\d+)|vue\/(\d+\.\d+\.\d+)\//i],
  ['handlebars', /handlebars[.-]?(\d+\.\d+\.\d+)|handlebars\.js\/(\d+\.\d+\.\d+)\//i],
  ['dompurify', /purify[.-]?(\d+\.\d+\.\d+)|dompurify@(\d+\.\d+\.\d+)|dompurify\/(\d+\.\d+\.\d+)\//i],
];
export function detectLibs(urls) {
  const found = new Map();
  for (const u of urls) for (const [name, re] of LIBS) {
    const m = re.exec(u) || (new RegExp(name.replace('-', '[-.]?') + '[^/]*\\.js\\?ver=(\\d+\\.\\d+\\.\\d+)', 'i').exec(u));
    const v = m?.slice(1).find(Boolean);
    if (v && !found.has(name)) found.set(name, v);
  }
  return [...found].map(([name, version]) => ({ name, version }));
}

// Exposed files. Each probe validates the body so a custom 200 page is not a false positive.
export const EXPOSE = [
  ['/.git/HEAD', 'โฟลเดอร์ .git (source code ทั้งหมด)', (t) => /^ref: refs\//.test(t)],
  ['/.env', 'ไฟล์ .env (รหัสผ่านฐานข้อมูล / key)', (t) => !/<html/i.test(t) && /^[A-Z][A-Z0-9_]+=/m.test(t)],
  ['/phpinfo.php', 'phpinfo.php (ข้อมูล server)', (t) => /phpinfo\(\)|<title>PHP \d/i.test(t)],
  ['/info.php', 'info.php (phpinfo)', (t) => /phpinfo\(\)|<title>PHP \d/i.test(t)],
  ['/server-status', 'Apache server-status', (t) => /Apache Server Status/i.test(t)],
  ['/.DS_Store', '.DS_Store (รายชื่อไฟล์)', (t) => t.includes('Bud1')],
  ['/wp-config.php.bak', 'wp-config.php.bak (รหัสผ่านฐานข้อมูล)', (t) => /DB_PASSWORD/.test(t)],
  ['/backup.sql', 'backup.sql (ฐานข้อมูล)', (t) => /CREATE TABLE|INSERT INTO/i.test(t)],
  ['/uploads/', 'Directory listing /uploads/', (t) => /<title>Index of \//i.test(t)],
  ['/backup/', 'Directory listing /backup/', (t) => /<title>Index of \//i.test(t)],
];
export const EXPOSE_FIX = 'ลบไฟล์ออกจาก web root หรือบล็อกที่ web server (nginx: location ~ /\\.(git|env) { deny all; }  Apache: RedirectMatch 404 /\\.(git|env)) ปิด directory listing (nginx: autoindex off; Apache: Options -Indexes) แล้วเปลี่ยนรหัสผ่าน/key ที่อาจหลุด';

// Lookalike domains for phishing watch. Returns candidate names (no DNS).
const SLD = /^(ac|co|or|go|in|net|com|org|mi|gov|edu)$/;
// Registrable domain: abc.go.th -> abc.go.th (not go.th), www.example.com -> example.com. IPs stay as they are.
export function regDomain(host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (isIp(h)) return h;
  const p = h.split('.');
  return p.slice(p.length > 2 && SLD.test(p.at(-2)) && p.at(-1).length === 2 ? -3 : -2).join('.');
}
const KEYS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const near = (c) => { for (const r of KEYS) { const i = r.indexOf(c); if (i >= 0) return [r[i - 1], r[i + 1]].filter(Boolean); } return []; };
const GLYPH = { o: ['0'], l: ['1', 'i'], i: ['1', 'l'], e: ['3'], a: ['4'], s: ['5'], m: ['rn'], w: ['vv'], g: ['q'] };
export function typoCandidates(domain) {
  const parts = domain.toLowerCase().split('.');
  if (parts.length < 2) return []; // single-label host (localhost, intranet name)
  const cut = parts.length > 2 && SLD.test(parts.at(-2)) && parts.at(-1).length === 2 ? -2 : -1;
  const name = parts.at(cut - 1), suffix = parts.slice(cut).join('.');
  const out = new Set();
  for (let i = 0; i < name.length; i++) {
    out.add(name.slice(0, i) + name.slice(i + 1));
    out.add(name.slice(0, i) + name[i] + name.slice(i));
    if (i < name.length - 1) out.add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2));
    for (const c of [...near(name[i]), ...(GLYPH[name[i]] || [])]) out.add(name.slice(0, i) + c + name.slice(i + 1));
    if (i > 0) out.add(name.slice(0, i) + '-' + name.slice(i));
  }
  const names = [...out].filter((n) => n && n !== name && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(n)).map((n) => `${n}.${suffix}`);
  const tlds = ['com', 'net', 'org', 'co', 'info', 'co.th', 'in.th', 'ac.th', 'or.th'].filter((t) => t !== suffix).map((t) => `${name}.${t}`);
  return [...tlds, ...names].slice(0, 120);
}

export function analyzeCaa(records) {
  if (!records.length) return { ok: null, value: 'ไม่มี CAA (CA ใดก็ออก certificate ได้)' };
  const issue = records.filter((r) => /\sissue\s/.test(r)).map((r) => r.split('"')[1]);
  const wild = records.filter((r) => /issuewild/.test(r)).map((r) => r.split('"')[1]);
  const iodef = records.find((r) => /iodef/.test(r));
  return { ok: issue.length > 0 || wild.length > 0, value: `CA ที่อนุญาต: ${issue.join(', ') || '-'}\nwildcard: ${wild.join(', ') || 'ใช้ตาม issue'}\nแจ้งเตือน (iodef): ${iodef ? iodef.split('"')[1] : 'ไม่ได้ตั้ง'}`,
    fix: iodef ? null : 'เพิ่ม CAA iodef เพื่อรับแจ้งเมื่อมีการขอ certificate ผิดเงื่อนไข' };
}

// Before/after: compare two report snapshots by check name
export function snapshot(r) {
  return { checkedAt: r.checkedAt, grade: r.grade, score: r.score,
    items: Object.fromEntries([...r.checks, ...(r.ncsa || []), ...(r.page || []), ...(r.exposure || [])].map((c) => [c.name, c.ok])),
    badCookies: r.cookies.filter((c) => c.issues.length).length, vulns: (r.vulns || []).reduce((n, v) => n + v.ids.length, 0) };
}
export function compareSnapshots(prev, cur) {
  const label = (ok) => (ok === true ? 'ผ่าน' : ok === false ? 'ไม่ผ่าน' : 'ไม่ทราบ');
  const rows = [['เกรด / คะแนน', `${prev.grade} (${prev.score})`, `${cur.grade} (${cur.score})`],
    ['Cookie ที่มีปัญหา', prev.badCookies, cur.badCookies], ['ช่องโหว่ library (CVE)', prev.vulns ?? '-', cur.vulns]];
  for (const k of Object.keys(cur.items)) // only items checked both times (file probe is optional)
    if (k in prev.items && prev.items[k] !== cur.items[k]) rows.push([k, label(prev.items[k]), label(cur.items[k])]);
  return rows;
}

// ---------- NIST Cybersecurity Framework (CSF) 2.0 mapping (NIST CSWP 29, 2024; US government work, public domain) ----------
// Each automated check is evidence for one CSF 2.0 subcategory. GV / RS / RC are organisational outcomes a scan cannot see.
export const CSF_FUNCTIONS = [
  ['GV', 'Govern', 'กำกับดูแล: นโยบาย บทบาท ความเสี่ยง supply chain'],
  ['ID', 'Identify', 'ระบุ: ทรัพย์สิน ช่องโหว่ การปรับปรุง'],
  ['PR', 'Protect', 'ป้องกัน: เข้ารหัส ตั้งค่า ควบคุมการเข้าถึง'],
  ['DE', 'Detect', 'ตรวจจับ: เฝ้าระวังต่อเนื่อง'],
  ['RS', 'Respond', 'ตอบสนอง: จัดการเหตุการณ์'],
  ['RC', 'Recover', 'กู้คืน: แผนกู้คืนและสื่อสาร'],
];
const CSF_BY_KEY = {
  // HTTP headers (check name)
  HTTPS: 'PR.DS-02', HSTS: 'PR.DS-02', 'Referrer-Policy': 'PR.DS-02',
  CSP: 'PR.PS-01', Clickjacking: 'PR.PS-01', 'X-Content-Type-Options': 'PR.PS-01', 'Permissions-Policy': 'PR.PS-01', 'ซ่อนเวอร์ชัน Server': 'PR.PS-01',
  // NCSA auto checks, page checks, host TLS, exposure (check id)
  https: 'PR.DS-02', port80: 'PR.IR-01', dnssec: 'PR.DS-02', cms: 'PR.PS-01', login: 'PR.IR-01', keepalive: 'PR.IR-04', waf: 'PR.IR-01',
  mixed: 'PR.DS-02', form: 'PR.DS-02', sri: 'ID.RA-09', third: 'GV.SC-07',
  'tls-ver': 'PR.DS-02', 'tls-cert': 'PR.DS-02', 'tls-chain': 'PR.DS-02',
  expose: 'PR.DS-01', securitytxt: 'ID.RA-08', ports: 'PR.IR-01',
  cookies: 'PR.DS-02', vulns: 'ID.RA-01',
};
export const csfOf = (c) => CSF_BY_KEY[c?.id] || CSF_BY_KEY[c?.name] || null;
export const csfTag = (c) => (csfOf(c) ? ` [${csfOf(c)}]` : '');

/** Pass / needs-fix / unknown per CSF function, from the automated results of one report. */
export function csfSummary(r) {
  const items = [
    ...(r.checks || []), ...(r.ncsa || []), ...(r.page || []),
    ...(r.exposure || []).filter((c) => c.id !== 'expose' || c.ok === false),
    ...(r.cookies ? [{ id: 'cookies', ok: r.cookies.every((c) => !c.issues?.length) }] : []),
    ...(r.vulns?.length ? [{ id: 'vulns', ok: r.vulns.some((v) => v.error) ? null : r.vulns.every((v) => !v.ids.length) }] : []),
  ];
  return CSF_FUNCTIONS.map(([fn, en, th]) => {
    const mine = items.filter((c) => csfOf(c)?.startsWith(fn + '.'));
    const cats = [...new Set(mine.map(csfOf))].sort();
    return { fn, en, th, cats, pass: mine.filter((c) => c.ok === true).length, fail: mine.filter((c) => c.ok === false).length, unknown: mine.filter((c) => c.ok == null).length };
  });
}
