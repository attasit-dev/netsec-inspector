import { downloadDocx } from './docx.js';
import { renderNcsaForm } from './ncsa-form.js';
import { fixPlan, PRI_LABEL, compareSnapshots, snapshot, csfTag, csfSummary } from './lib.js';

const $ = (id) => document.getElementById(id);
const tr = (cells) => {
  const r = document.createElement('tr');
  for (const c of cells) {
    const td = document.createElement('td');
    if (c && typeof c === 'object') { td.textContent = c.text; td.className = c.cls; } else td.textContent = c ?? '-';
    r.append(td);
  }
  return r;
};
const HOWTO = [
  ['PHP (php.ini)', 'session.cookie_secure = 1, session.cookie_httponly = 1, session.cookie_samesite = "Lax"'],
  ['Laravel (config/session.php)', "'secure' => true, 'http_only' => true, 'same_site' => 'lax'  (หรือ SESSION_SECURE_COOKIE=true ใน .env)"],
  ['Node.js / Express', "res.cookie('sid', v, { secure: true, httpOnly: true, sameSite: 'lax' })"],
  ['ASP.NET Core', 'options.Cookie.SecurePolicy = CookieSecurePolicy.Always; options.Cookie.HttpOnly = true; options.Cookie.SameSite = SameSiteMode.Lax'],
  ['Django (settings.py)', 'SESSION_COOKIE_SECURE = True, CSRF_COOKIE_SECURE = True, SESSION_COOKIE_SAMESITE = "Lax"'],
  ['nginx (แก้ที่ proxy)', 'proxy_cookie_flags ~ secure httponly samesite=lax;  (nginx 1.19.3 ขึ้นไป)'],
  ['Apache', 'Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"'],
];
const pass = (ok) => (ok == null ? { text: 'ไม่ทราบ', cls: 'na' } : { text: ok ? 'ผ่าน' : 'ไม่ผ่าน', cls: ok ? 'ok' : 'bad' });

const { report: r } = await chrome.storage.session.get('report');
if (!r) {
  document.body.textContent = 'ไม่มีข้อมูลรายงาน กรุณาเปิดจาก popup ของ extension';
} else {
  const when = new Date(r.checkedAt).toLocaleString('th-TH', { dateStyle: 'long', timeStyle: 'short' });
  const host = new URL(r.url).hostname;
  document.title = `รายงานความปลอดภัย ${host}`;
  $('sub').textContent = `สร้างโดย NetSec Inspector เมื่อ ${when}`;
  $('meta').replaceChildren(
    tr(['URL', r.url]), tr(['โดเมน', host]), tr(['IP ที่เชื่อมต่อ', r.ip]),
    tr(['DNS A', r.dns.a.join(', ')]), tr(['DNS AAAA', r.dns.aaaa.join(', ')]),
    tr(['Web server', r.headers.server]), tr(['วันเวลาที่ตรวจ', when]),
  );
  const failed = r.checks.filter((c) => !c.ok);
  const badCookies = r.cookies.filter((c) => c.issues.length);
  $('grade').textContent = r.grade;
  $('grade').className = 'grade ' + (r.score >= 75 ? 'ok' : 'bad');
  $('sumText').textContent = `คะแนน ${r.score}/100 ผ่าน ${r.checks.length - failed.length} จาก ${r.checks.length} รายการ` +
    (failed.length ? `\nต้องแก้ไข: ${failed.map((c) => c.name).join(', ')}` : '\nไม่พบรายการที่ต้องแก้ไข') +
    `\nCookie ที่มีปัญหา ${badCookies.length} จาก ${r.cookies.length}` +
    `\nตรวจหน้าเว็บ: ไม่ผ่าน ${(r.page || []).filter((c) => c.ok === false).length} รายการ · ช่องโหว่ library: ${(r.vulns || []).reduce((n, v) => n + v.ids.length, 0)} รายการ` +
    (r.exposure ? `\nไฟล์ที่ไม่ควรเปิด: ${r.exposure.filter((c) => c.id === 'expose' && !c.ok).length} รายการ` : '');
  const NOAUTO = { GV: 'นโยบาย บทบาท การบริหารความเสี่ยง: ประเมินในแบบ ค1', DE: 'เปิด "ติดตามรายวัน" ใน popup ช่วยเฝ้าระวังภายนอก (DE.CM-01) ที่เหลือใช้ระบบ log/SIEM ขององค์กร', RS: 'แผนรับมือเหตุการณ์: ประเมินในแบบ ค1', RC: 'แผนกู้คืนและสำรองข้อมูล: ประเมินในแบบ ค1' };
  $('csf').replaceChildren(...csfSummary(r).map((f) => tr([`${f.fn} ${f.en}`, f.th, f.cats.join(', ') || NOAUTO[f.fn] || '-', f.pass, f.fail ? { text: String(f.fail), cls: 'bad' } : 0, f.unknown])));
  $('checks').replaceChildren(...r.checks.map((c, i) => tr([i + 1, c.name + csfTag(c), pass(c.ok), c.note, c.ok ? '-' : c.fix])));
  $('cookies').replaceChildren(...(r.cookies.length
    ? r.cookies.map((c) => tr([c.name, c.domain, pass(!c.issues.length), c.issues.join(', ') || '-']))
    : [tr(['ไม่พบ cookie', '', '', ''])]));
  const byIssue = {};
  r.cookies.forEach((c) => c.issues.forEach((iss, i) => { byIssue[iss] ??= { n: 0, fix: c.fixes[i] }; byIssue[iss].n++; }));
  if (badCookies.length) $('cookieFix').replaceChildren(...Object.entries(byIssue).map(([iss, v]) => tr([iss, v.n, v.fix])));
  else $('cookieFixBox').remove();
  if (badCookies.length) $('cookieHowto').replaceChildren(...HOWTO.map(tr));
  else $('howto').remove();
  const ncsa = r.ncsa || [];
  $('ncsa').replaceChildren(...ncsa.map((c, i) => tr([i + 1, c.name + csfTag(c), pass(c.ok), c.note, c.ok ? '-' : c.fix])));

  const page = r.page || [];
  $('page').replaceChildren(...page.map((c, i) => tr([i + 1, c.name + csfTag(c), pass(c.ok), c.note, c.ok === false ? c.fix : '-'])));
  const vulns = r.vulns || [];
  $('vulns').replaceChildren(...(vulns.length ? vulns.map((v) => tr([v.name, v.version, pass(v.error ? null : !v.ids.length), v.error || v.ids.join(', ') || 'ไม่พบช่องโหว่ที่รู้จัก']))
    : [tr(['ไม่พบ library ที่ระบุเวอร์ชันได้', '', '', ''])]));
  const ex = r.exposure;
  const exBad = (ex || []).filter((c) => c.id === 'expose' && !c.ok);
  const sec = (ex || []).find((c) => c.id === 'securitytxt');
  $('exposeSum').textContent = !ex ? 'ยังไม่ได้ตรวจ (กด "ตรวจไฟล์" ใน popup ก่อนเปิดรายงาน)'
    : `${exBad.length ? `พบไฟล์ที่ไม่ควรเปิด ${exBad.length} รายการ` : 'ไม่พบไฟล์ที่ไม่ควรเปิด'} จาก ${ex.filter((c) => c.id === 'expose').length} path · security.txt: ${sec?.ok ? 'มี' : 'ไม่มี'}`;
  $('expose').replaceChildren(...(ex || []).filter((c) => c.ok === false || c.id === 'securitytxt' || c.id === 'ports').map((c) => tr([c.name + csfTag(c), pass(c.ok), c.note, c.ok === false ? c.fix : '-'])));
  if (r.prev) {
    $('cmpHead').textContent = `ครั้งก่อน: ${new Date(r.prev.checkedAt).toLocaleString('th-TH', { dateStyle: 'long', timeStyle: 'short' })}`;
    $('cmp').replaceChildren(...compareSnapshots(r.prev, snapshot(r)).map(tr));
  } else { $('cmpHead').textContent = 'ยังไม่มีผลครั้งก่อน (ครั้งถัดไปที่กดรายงาน Audit จะแสดงการเปรียบเทียบ)'; $('cmp').closest('table').remove(); }

  await renderNcsaForm(r, host);
  const plan = fixPlan(r);
  $('plan').replaceChildren(...plan.map((p) => tr([{ text: PRI_LABEL[p.pri], cls: p.pri === 1 ? 'bad' : p.pri === 2 ? 'na' : '' }, p.item, p.problem, p.how, p.verify])));
  $('planNone').hidden = plan.length > 0;

  // Cookie values can be live session tokens: only the internal report shows them in full.
  const mask = (v) => v.split('\n').map((c) => c.replace(/^([^=;]+)=([^;]*)/, (_, n, val) => `${n}=${val ? val.slice(0, 4) + '…(ซ่อน)' : ''}`)).join('\n');
  const setMode = (m) => {
    document.body.className = 'mode-' + m;
    $('raw').textContent = Object.entries(r.headers).map(([k, v]) => `${k}: ${k === 'set-cookie' && m === 'share' ? mask(v) : v}`).join('\n');
    $('banner').className = m + '-b';
    $('banner').textContent = m === 'internal'
      ? 'ฉบับภายใน: มีข้อมูลลับ (ค่า cookie/session) และแผนแก้ไข ห้ามส่งต่อนอกทีม'
      : 'ฉบับส่งต่อ: ซ่อนข้อมูลลับแล้ว';
    document.title = `รายงานความปลอดภัย ${host} (${m === 'internal' ? 'ฉบับภายใน' : 'ฉบับส่งต่อ'})`;
  };
  document.querySelectorAll('input[name=mode]').forEach((i) => (i.onchange = () => setMode(i.value)));
  setMode('share');
}
$('print')?.addEventListener('click', () => print());
$('word')?.addEventListener('click', () => downloadDocx(document.body, document.title.replace(/[\\/:*?"<>|]/g, '_') + '.docx'));
