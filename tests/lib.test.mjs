import assert from 'node:assert/strict';
import { gradeHeaders, cookieIssues, subnet } from '../lib.js';

const good = gradeHeaders('https://a.com', {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin', 'permissions-policy': 'camera=()', server: 'nginx',
});
assert.equal(good.score, 100); assert.equal(good.grade, 'A');

const bad = gradeHeaders('http://a.com', { server: 'Apache/2.4.1', 'content-security-policy': "script-src 'unsafe-inline'" });
assert.equal(bad.grade, 'F');
assert.equal(bad.checks.find((c) => c.name === 'CSP').ok, false);

assert.deepEqual(cookieIssues([{ name: 'PHPSESSID', domain: 'a', secure: false, httpOnly: false, sameSite: 'no_restriction' }], true)[0].issues.length, 3);
assert.deepEqual(cookieIssues([{ name: '_ga', domain: 'a', secure: true, httpOnly: false, sameSite: 'unspecified' }], true)[0].issues, []);
assert.deepEqual(cookieIssues([{ name: 'XSRF-TOKEN', domain: 'a', secure: true, httpOnly: false, sameSite: 'lax' }], true)[0].issues, []);
assert.deepEqual(cookieIssues([{ name: 's', domain: 'a', secure: true, httpOnly: true, sameSite: 'lax' }], true)[0].issues, []);

const s = subnet('192.168.1.130/26');
assert.equal(s.network, '192.168.1.128/26'); assert.equal(s.broadcast, '192.168.1.191');
assert.equal(s.netmask, '255.255.255.192'); assert.equal(s.hosts, 62); assert.equal(s.first, '192.168.1.129');
assert.equal(subnet('10.0.0.0/8').broadcast, '10.255.255.255');
assert.equal(subnet('1.2.3.4/32').hosts, 1);
assert.equal(subnet('0.0.0.0/0').hosts, 4294967294);
assert.throws(() => subnet('300.1.1.1/24'));
console.log('all tests passed');
assert.equal(cookieIssues([{ name: 'x', domain: 'a', secure: false, httpOnly: true, sameSite: 'lax' }], true)[0].fixes[0], 'เพิ่ม Secure ให้ส่ง cookie เฉพาะผ่าน HTTPS');
console.log('cookie fix ok');
import { detectWaf, detectCms, ncsaChecks, NCSA_STD, applies, overallLevel, requiredItems, ncsaScore, keepAliveSeconds } from '../lib.js';
assert.equal(detectWaf({ 'cf-ray': 'x' }), 'Cloudflare');
assert.equal(detectWaf({}, ['BIGipServerpool']), 'F5 BIG-IP');
assert.equal(detectWaf({ server: 'nginx' }), null);
const wp = detectCms('<meta name="generator" content="WordPress 6.4.2" />', {});
assert.deepEqual([wp.name, wp.version, wp.loginPath], ['WordPress', '6.4.2', '/wp-login.php']);
assert.equal(detectCms('<link href="/wp-content/x.css">', {}).version, null);
assert.equal(detectCms('<html></html>', {}), null);
assert.equal(detectCms('', { 'x-generator': 'Drupal 10 (https://www.drupal.org)' }).name, 'Drupal');
const nc = ncsaChecks({ https: true, port80: 'redirect', dnssec: false, cms: wp, loginExposed: true, waf: null });
const byId = Object.fromEntries(nc.map((c) => [c.id, c.ok]));
assert.deepEqual(byId, { https: true, port80: true, dnssec: false, cms: false, login: false, keepalive: null, waf: null });
assert.equal(ncsaChecks({ https: true, port80: 'open', dnssec: null, cms: null, loginExposed: null, waf: 'Cloudflare' }).find((c) => c.id === 'port80').ok, false);
const autoIds = new Set([...nc.map((c) => c.id), 'headers', 'hidever', 'impact', 'tls', 'ports']);
assert.ok(NCSA_STD.filter((i) => i.auto).every((i) => i.auto.every((k) => autoIds.has(k))));
assert.equal(new Set(NCSA_STD.map((i) => i.id)).size, NCSA_STD.length);
assert.equal(keepAliveSeconds({ 'keep-alive': 'timeout=5, max=100' }), 5);
assert.equal(keepAliveSeconds({}), null);
assert.equal(applies({ when: 'gov' }, { type: 'private' }), false);
assert.equal(applies({ when: 'govcii' }, { type: 'cii' }), true);
assert.equal(applies({}, {}), true);
assert.equal(applies({ when: 'gov' }, {}), true);
assert.equal(applies({ when: 'cloud' }, { hosting: 'onprem' }), false);
assert.equal(overallLevel({ a: 'ต่ำ' }), null);
assert.equal(overallLevel(Object.fromEntries([...Array(12)].map((_, i) => [i, i === 3 ? 'กลาง' : 'ต่ำ']))), 'กลาง');
const lowItems = requiredItems({ type: 'private' }, 'ต่ำ');
assert.ok(!lowItems.some((i) => i.id === '6.3.1' || i.id === '5.6.4'));
assert.ok(requiredItems({ type: 'gov' }, 'สูง').some((i) => i.id === '6.3.1') && requiredItems({ type: 'gov' }, 'สูง').some((i) => i.id === '5.6.4'));
assert.equal(NCSA_STD.filter((i) => i.kind === 'req').length, 32);
const sc = ncsaScore(lowItems, { '5.1.1': 'ดำเนินการแล้ว', '5.2.1': 'ต้องปรับปรุง' }); // legacy wording still counts
assert.equal(sc.done, 1); assert.equal(sc.todo[0].id, '5.2.1'); assert.equal(sc.total, lowItems.length);
console.log('ncsa ok');
import { isIp, ptrName, summarizeRdap } from '../lib.js';
assert.ok(isIp('8.8.8.8') && isIp('2001:db8::1') && !isIp('example.com'));
assert.equal(ptrName('8.8.4.4'), '4.4.8.8.in-addr.arpa');
const rd = Object.fromEntries(summarizeRdap({
  ldhName: 'EXAMPLE.COM', status: ['active'], events: [{ eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' }],
  entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'RESERVED-IANA']]] }],
  nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }],
}));
assert.deepEqual(rd, { 'ชื่อ': 'EXAMPLE.COM', Registrar: 'RESERVED-IANA', 'สถานะ': 'active', 'วันหมดอายุ': '2027-08-13', 'Name servers': 'a.iana-servers.net' });
console.log('rdap ok');
import { analyzeSpf, analyzeDmarc, findTxt, parseCymru, dnsblStatus, txtJoin } from '../lib.js';
assert.equal(txtJoin('"v=spf1 include:a" " -all"'), 'v=spf1 include:a -all');
assert.equal(analyzeSpf(['v=spf1 include:_spf.google.com ~all']).ok, true);
assert.equal(analyzeSpf(['v=spf1 +all']).ok, false);
assert.equal(analyzeSpf(['v=spf1 -all', 'v=spf1 ~all']).ok, false);
assert.equal(analyzeSpf(['google-site-verification=x']).value, 'ไม่พบ SPF record');
assert.equal(analyzeDmarc(['v=DMARC1; p=reject; rua=mailto:x@y']).ok, true);
assert.equal(analyzeDmarc(['v=DMARC1; p=none']).ok, false);
assert.equal(analyzeDmarc([]).ok, false);
assert.equal(findTxt(['x', '"v=BIMI1; l=https://a/logo.svg"'], /^v=BIMI1/i), 'v=BIMI1; l=https://a/logo.svg');
assert.deepEqual(parseCymru('15169 | 8.8.8.0/24 | US | arin | 2023-12-28'), { asn: '15169', prefix: '8.8.8.0/24', cc: 'US', rir: 'arin', date: '2023-12-28' });
assert.equal(dnsblStatus([]).ok, true);
assert.equal(dnsblStatus(['127.0.0.2']).ok, false);
assert.equal(dnsblStatus(['127.255.255.254']).ok, null);
console.log('mail ok');

import { fixPlan } from '../lib.js';
{
  const plan = fixPlan({ url: 'https://ex.com/', checks: [{ name: 'CSP', ok: false, note: 'ไม่มี' }, { name: 'HTTPS', ok: true }],
    cookies: [{ name: 'laravel_session', issues: ['ไม่มี Secure'] }, { name: '_ga', issues: ['ไม่มี Secure'] }, { name: 'ok', issues: [] }],
    ncsa: [{ id: 'dnssec', name: 'DNSSEC', ok: false, note: 'ไม่ได้เปิด', fix: 'เปิด' }, { id: 'waf', ok: null }] });
  assert.deepEqual(plan.map((p) => p.pri), [1, 2, 2, 3]);
  assert.equal(plan[0].item, 'Cookie session / token');
  assert.match(plan[1].how, /add_header Content-Security-Policy/);
  assert.match(plan[3].item, /Cookie อื่น 1/);
  console.log('fix plan ok');
}

import { dnsFixPlan } from '../lib.js';
{
  const g = [{ rows: [{ label: 'CAA', value: '-', ok: null }, { label: 'DNSSEC', value: 'ไม่ได้เปิด', ok: false }] },
    { rows: [{ label: 'SPF', value: 'v=spf1 include:x ~all', ok: true }, { label: 'DMARC', value: 'v=DMARC1; p=none', ok: false, fix: 'ตั้ง p=quarantine' },
      { label: 'TLSRPT', value: 'ไม่พบ', ok: null }] },
    { rows: [{ label: 'tor.dan.me.uk - Tor node (1.2.3.4)', value: 'อยู่ในรายการ', ok: false, fix: 'ตรวจ' }, { label: 'วันหมดอายุ', value: '2027-01-01', ok: null }] }];
  const p = dnsFixPlan(g, 'ex.com', Date.parse('2026-12-17'));
  assert.deepEqual(p.map((x) => x.item), ['DMARC', 'Blacklist: tor.dan.me.uk - Tor node (1.2.3.4)', 'อายุโดเมน', 'DNSSEC', 'CAA', 'SPF', 'TLSRPT']);
  assert.match(p.find((x) => x.item === 'SPF').how, /-all"/);
  console.log('dns fix plan ok');
}

import { analyzeCsp, corsCheck, detectLibs, typoCandidates, analyzeCaa, compareSnapshots, EXPOSE } from '../lib.js';
{
  assert.equal(analyzeCsp('')[0].ok, false);
  const c = analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'");
  assert.deepEqual(c.map((x) => x.ok), [false, true, false, false]);
  assert.equal(analyzeCsp("default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'").every((x) => x.ok), true);
  assert.equal(corsCheck({ 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }).ok, false);
  assert.equal(corsCheck({}).ok, true);
  assert.deepEqual(detectLibs(['https://code.jquery.com/jquery-3.4.1.min.js', 'https://x/wp-includes/js/jquery/jquery.js?ver=3.7.1', 'https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js']),
    [{ name: 'jquery', version: '3.4.1' }, { name: 'bootstrap', version: '5.3.2' }]);
  const t = typoCandidates('www.tni.ac.th');
  assert.ok(t.includes('tni.com') && t.includes('tn.ac.th') && t.includes('tmi.ac.th') && !t.includes('tni.ac.th'));
  assert.equal(analyzeCaa(['0 issue "digicert.com"']).ok, true);
  assert.equal(analyzeCaa([]).ok, null);
  assert.equal(EXPOSE.find((e) => e[0] === '/.env')[2]('<html>APP_KEY=1'), false);
  assert.equal(EXPOSE.find((e) => e[0] === '/.env')[2]('APP_KEY=base64:x\nDB_PASSWORD=y'), true);
  assert.equal(EXPOSE.find((e) => e[0] === '/.git/HEAD')[2]('ref: refs/heads/main'), true);
  const rows = compareSnapshots({ grade: 'D', score: 50, items: { CSP: false, HSTS: true }, badCookies: 3, vulns: 2 }, { grade: 'B', score: 80, items: { CSP: true, HSTS: true }, badCookies: 0, vulns: 0 });
  assert.deepEqual(rows.at(-1), ['CSP', 'ไม่ผ่าน', 'ผ่าน']);
  assert.equal(rows.length, 4);
  console.log('extra checks ok');
}

// optional NetSec Host: TLS rows and fix plan
{
  const { tlsChecks } = await import('../native.js');
  const soon = new Date(Date.now() + 10 * 864e5).toISOString().slice(0, 10);
  const c = tlsChecks({ protocol: 'Tls13', supports: { Tls: true, Tls11: false, Tls12: true, Tls13: true }, cert: { subject: 'CN=a', issuer: 'CN=b', notAfter: soon, chainError: 'RemoteCertificateChainErrors' } }, 'host');
  assert.equal(c[0].ok, false); assert.match(c[0].fix, /TLS 1\.0/); assert.doesNotMatch(c[0].fix, /TLS 1\.1,/);
  assert.equal(c[1].ok, false); assert.equal(c[2].ok, false);
  const d = tlsChecks({ protocol: 'TLS 1.3', cert: { subject: 's', issuer: 'i', notAfter: '2099-01-01' } }, 'debugger');
  assert.equal(d[0].ok, true); assert.equal(d[1].ok, true);
  assert.equal(tlsChecks(null)[0].ok, null);
  const plan = dnsFixPlan([{ title: 'x', rows: [{ label: 'SMTP (mx:25)', value: 'banner\nSTARTTLS: ไม่มี', ok: false, fix: 'เปิด STARTTLS', native: true }, { label: 'TLS version', value: 'v', ok: false, fix: 'ปิด TLS 1.0', native: true }] }], 'a.th');
  assert.ok(plan.some((r) => r.item === 'TLS version' && r.pri === 1)); assert.ok(plan.some((r) => r.item.startsWith('SMTP') && r.pri === 2));
  console.log('native ok');
}

// NCSA gaps: official items, ค6 exemptions shown but not scored, purpose as a list
{
  const { ncsaItems, ST_REQ } = await import('../lib.js');
  assert.equal(ST_REQ[1], 'ยังต้องปรับปรุง');
  const low = ncsaItems({ type: 'gov', purpose: ['info'] }, 'ต่ำ');
  assert.ok(low.find((i) => i.id === '6.1.1').exempt && low.find((i) => i.id === '6.1.1#3').exempt);
  const mid = ncsaItems({ type: 'gov', purpose: ['info'] }, 'กลาง');
  assert.ok(!mid.find((i) => i.id === '6.1.1').exempt && mid.find((i) => i.id === '6.1.1#3').exempt && !mid.find((i) => i.id === '6.1.1#2').exempt);
  assert.match(mid.find((i) => i.id === '6.2.3').note, /\(5\)–\(7\)/);
  assert.ok(!ncsaItems({ type: 'gov' }, 'สูง').some((i) => i.exempt));
  assert.ok(!low.some((i) => i.id === '5.6.3')); // no e-transactions
  assert.ok(ncsaItems({ type: 'gov', purpose: ['info', 'tx'] }, 'ต่ำ').some((i) => i.id === '5.6.3'));
  assert.ok(!ncsaItems({ type: 'regulator' }, 'ต่ำ').some((i) => i.id === '5.6.4')); // เฉพาะหน่วยงานของรัฐ
  const s2 = ncsaScore(low, { '6.1.1': 'ยังต้องปรับปรุง', '5.1.1': 'ยังต้องปรับปรุง', '5.2.1': 'ดำเนินการแล้ว', '6.2.6#0': 'อยู่ระหว่างดำเนินการ' });
  assert.equal(s2.total, low.filter((i) => i.kind === 'req' && !i.exempt).length);
  assert.deepEqual(s2.todo.map((i) => i.id), ['5.1.1']); assert.equal(s2.assessed, 2); assert.equal(s2.recProg, 1);
  console.log('ncsa gaps ok');
}

// NIST CSF 2.0 mapping
{
  const { csfOf, csfSummary } = await import('../lib.js');
  assert.equal(csfOf({ name: 'HSTS' }), 'PR.DS-02');
  assert.equal(csfOf({ id: 'securitytxt', name: 'security.txt' }), 'ID.RA-08');
  const s = csfSummary({ checks: [{ name: 'HTTPS', ok: true }, { name: 'CSP', ok: false }], ncsa: [{ id: 'port80', ok: null }], page: [{ id: 'third', ok: false }],
    cookies: [{ issues: [] }], vulns: [{ ids: ['GHSA-x'] }], exposure: [{ id: 'expose', ok: true }, { id: 'securitytxt', ok: false }] });
  const by = Object.fromEntries(s.map((x) => [x.fn, x]));
  assert.deepEqual([by.PR.pass, by.PR.fail, by.PR.unknown], [2, 1, 1]);
  assert.deepEqual([by.ID.fail, by.GV.fail, by.DE.pass + by.DE.fail, by.RS.cats.length], [2, 1, 0, 0]);
  // registrable domain (third-party / SRI / form checks): Thai second-level domains are not one site
{ const { regDomain, maskCookies, ncsaChecks: nc } = await import('../lib.js');
  assert.equal(regDomain('www.abc.go.th'), 'abc.go.th');
  assert.notEqual(regDomain('abc.go.th'), regDomain('xyz.go.th'));
  assert.equal(regDomain('cdn.shop.co.th'), 'shop.co.th');
  assert.equal(regDomain('static.example.com'), 'example.com');
  assert.equal(regDomain('10.0.0.1'), '10.0.0.1');
  // exported JSON / shareable report: cookie values hidden
  assert.equal(maskCookies('sid=abcdef123; Path=/; HttpOnly\nlang=th'), 'sid=abcd…(ซ่อน); Path=/; HttpOnly\nlang=th…(ซ่อน)');
  // port 80 that could not be checked is unknown, never a pass
  assert.equal(nc({ https: true, port80: null }).find((c) => c.id === 'port80').ok, null);
  assert.equal(nc({ https: true, port80: 'closed' }).find((c) => c.id === 'port80').ok, true);
}
console.log('csf ok');
}
