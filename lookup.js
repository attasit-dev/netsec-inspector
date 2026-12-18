import { downloadDocx } from './docx.js';
import { dnsFixPlan, PRI_LABEL } from './lib.js';
const $ = (id) => document.getElementById(id);
const tr = (cells) => {
  const r = document.createElement('tr');
  for (const c of cells) { const td = document.createElement('td'); td.textContent = c ?? '-'; td.style.whiteSpace = 'pre-line'; r.append(td); }
  return r;
};

const { lookup: l } = await chrome.storage.session.get('lookup');
if (!l) {
  document.body.textContent = 'ไม่มีข้อมูลรายงาน กรุณาค้นหาจากแท็บ Network Tools ของ extension';
} else {
  const when = new Date(l.checkedAt).toLocaleString('th-TH', { dateStyle: 'long', timeStyle: 'short' });
  document.title = `รายงาน DNS / Whois ${l.q}`;
  $('sub').textContent = `สร้างโดย NetSec Inspector เมื่อ ${when}`;
  $('meta').replaceChildren(tr(['คำค้น', l.q]), tr(['วันเวลาที่ค้นหา', when]));
  $('meta').append(tr(['ประเภทการค้นหา', l.type || 'ALL']));
  const st = (ok) => (ok === true ? ['ผ่าน', 'ok'] : ok === false ? ['ไม่ผ่าน', 'bad'] : ['ข้อมูล', 'na']);
  $('groups').replaceChildren(...l.groups.flatMap((g, i) => {
    const h = document.createElement('h2'); h.textContent = `${i + 2}. ${g.title}`;
    const t = document.createElement('table'); t.className = 'g';
    t.innerHTML = '<colgroup><col style="width:24%"><col style="width:10%"><col style="width:38%"><col style="width:28%"></colgroup><thead><tr><th>รายการ</th><th>ผล</th><th>ค่า</th><th>คำแนะนำ</th></tr></thead>';
    const b = document.createElement('tbody');
    for (const r of g.rows) {
      const x = tr([r.label, st(r.ok)[0], r.value, r.fix || '-']);
      x.children[1].className = st(r.ok)[1];
      b.append(x);
    }
    t.append(b);
    return [h, t];
  }));
  $('subnetH').textContent = `${l.groups.length + 2}. Subnet`;
  $('planH').textContent = `${l.groups.length + (l.subnet ? 3 : 2)}. สิ่งที่ต้องแก้ไข (ฉบับภายใน)`;
  const plan = dnsFixPlan(l.groups, l.q);
  $('plan').replaceChildren(...plan.map((p) => {
    const x = tr([PRI_LABEL[p.pri], p.item, p.problem, p.how, p.verify]);
    x.children[0].className = p.pri === 1 ? 'bad' : p.pri === 2 ? 'na' : '';
    return x;
  }));
  $('planNone').hidden = plan.length > 0;
  const setMode = (m) => {
    document.body.className = 'mode-' + m;
    $('banner').className = m + '-b';
    $('banner').textContent = m === 'internal' ? 'ฉบับภายใน: มีรายการที่ต้องแก้ไข ใช้ในทีม ห้ามส่งต่อ' : 'ฉบับส่งต่อ: สรุปผลการตรวจ';
    document.title = `รายงาน DNS / Whois ${l.q} (${m === 'internal' ? 'ฉบับภายใน' : 'ฉบับส่งต่อ'})`;
  };
  document.querySelectorAll('input[name=mode]').forEach((i) => (i.onchange = () => setMode(i.value)));
  setMode('share');
  if (l.subnet) $('subnet').replaceChildren(...l.subnet.map(([k, v]) => tr([k, String(v)])));
  else $('subnetBox').remove();
}
$('print')?.addEventListener('click', () => print());
$('word')?.addEventListener('click', () => downloadDocx(document.body, document.title.replace(/[\\/:*?"<>|]/g, '_') + '.docx'));
