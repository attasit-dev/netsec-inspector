// แบบ ค1 (ส่วนที่ 1-3) และ ค2 ของมาตรฐานเว็บไซต์ สกมช. 2568 ในหน้ารายงาน
import { NCSA_STD, ST_REQ, ST_REC, LEVELS, ncsaItems, overallLevel, ncsaScore } from './lib.js';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
const td = (...kids) => el('td', {}, ...kids);

const INFO = [
  ['org', 'ชื่อหน่วยงาน'],
  ['service', 'เว็บไซต์ให้บริการด้าน'],
  ['province', 'จังหวัด'],
  ['regulator', 'หน่วยงานควบคุมหรือกำกับดูแล'],
  ['type', 'ประเภทหน่วยงาน', [['gov', 'หน่วยงานของรัฐ'], ['regulator', 'หน่วยงานควบคุมหรือกำกับดูแล'], ['cii', 'โครงสร้างพื้นฐานสำคัญทางสารสนเทศ (CII)'], ['private', 'ภาคเอกชน']]],
  ['unit', 'หน่วยงานที่รับผิดชอบเว็บไซต์ (ข้อ 5.4.2)'],
  ['sitename', 'ชื่อเว็บไซต์'],
  ['url', 'การเข้าถึงเว็บไซต์ (URL)'],
  ['sitetype', 'ประเภทเว็บไซต์', [['main', 'เว็บไซต์หลัก'], ['intranet', 'Intranet'], ['other', 'อื่น ๆ']]],
  ['purpose', 'วัตถุประสงค์การให้บริการ', [['info', 'เผยแพร่ข้อมูลสาธารณะ'], ['cii', 'ให้บริการ CII'], ['tx', 'ธุรกรรมอิเล็กทรอนิกส์'], ['other', 'อื่น ๆ']], 'multi'],
  ['hosting', 'การให้บริการ (Hosting)', [['onprem', 'On-Premises'], ['cloud', 'Cloud Service'], ['hosting', 'Web Hosting'], ['other', 'อื่น ๆ']]],
  ['date', 'วันที่ประเมิน'],
  ['assessor', 'ผู้ตอบแบบประเมิน'],
  ['position', 'ตำแหน่ง'],
  ['dept', 'สังกัดหน่วยงาน (ภายใน)'],
  ['phone', 'เบอร์โทร'],
  ['email', 'อีเมล'],
  ['contact', 'ช่องทางติดต่ออื่น'], // older saves
];
const AREAS = ['ค1 ความเสียหายทางการเงิน ทรัพย์สิน หรือชื่อเสียง', 'ค2 ผลกระทบต่อชีวิต ร่างกาย สุขภาพ หรือทรัพย์สินของผู้ใช้/ประชาชน', 'ค3 ความสามารถในการปฏิบัติหน้าที่ของหน่วยงาน', 'ค4 ความมั่นคงของชาติและความสงบเรียบร้อยภายในประเทศ'];

const select = (opts, value, onchange) => {
  const s = el('select', { onchange: () => onchange(s.value) }, el('option', { value: '', textContent: '-' }), ...opts.map(([v, t]) => el('option', { value: v, textContent: t })));
  s.value = value || '';
  return s;
};
// several choices, stored as a list
const checks = (opts, value, onchange) => {
  const cur = new Set([].concat(value || []));
  return el('div', {}, ...opts.map(([v, t]) => {
    const c = el('input', { type: 'checkbox', checked: cur.has(v), onchange: () => { c.checked ? cur.add(v) : cur.delete(v); onchange([...cur]); } });
    return el('label', { style: 'margin-right:12px;white-space:nowrap' }, c, ' ' + t);
  }));
};
const editable = (value, oninput) => { const d = el('div', { className: 'ed', contentEditable: 'true', textContent: value || '' }); d.oninput = () => oninput(d.innerText.trim()); return d; };

export async function renderNcsaForm(r, host) {
  const key = 'ncsa2:' + host;
  const d = { info: {}, impact: {}, st: {}, ev: {}, c2: {}, ...(await chrome.storage.local.get(key))[key] };
  d.info.url ??= r.url;
  d.info.date ??= new Date().toLocaleDateString('th-TH', { dateStyle: 'long' });
  // saves from before 17 Dec 2569 used short ids; section 5 maps 1:1 to the official item numbers
  const OLD = { ctx: '5.1.1', policy: '5.2.1', policyrev: '5.2.2', riskfw: '5.3.1', riskcii: '5.3.2', riskreg: '5.3.3', lod: '5.4.1', owner: '5.4.2', roles: '5.4.3', reqs: '5.5.1', cia: '5.6.1', impact: '5.6.2', etda: '5.6.3', govweb: '5.6.4', cloud: '5.6.5', vapro: '5.6.6', ncsagl: '5.6.7', backupgl: '5.6.8', log: '5.6.9', decom: '5.6.10' };
  for (const m of [d.st, d.ev, d.c2]) for (const [o, n] of Object.entries(OLD)) if (o in m) { m[n] ??= m[o]; delete m[o]; }
  if (typeof d.info.purpose === 'string') d.info.purpose = [d.info.purpose];
  let timer;
  const save = () => { clearTimeout(timer); timer = setTimeout(() => chrome.storage.local.set({ [key]: d }), 300); };

  // ผลตรวจอัตโนมัติที่ใช้ติ๊กให้
  const okOf = (name) => r.checks.find((c) => c.name === name)?.ok;
  const auto = Object.fromEntries((r.ncsa || []).map((c) => [c.id, c]));
  auto.headers = { ok: ['HSTS', 'CSP', 'Clickjacking', 'X-Content-Type-Options'].every(okOf), note: 'ผลตรวจ HTTP Security Headers หัวข้อ 3', fix: 'ตั้ง HSTS, Content-Security-Policy, X-Frame-Options และ X-Content-Type-Options ตามคำแนะนำในหัวข้อ 3' };
  auto.hidever = { ok: okOf('ซ่อนเวอร์ชัน Server'), note: r.checks.find((c) => c.name === 'ซ่อนเวอร์ชัน Server')?.note, fix: r.checks.find((c) => c.name === 'ซ่อนเวอร์ชัน Server')?.fix };

  // read-only results from NetSec Host / Chrome debugger (TLS) and the consented port check
  const tv = (r.page || []).find((c) => c.id === 'tls-ver'), tc = (r.page || []).find((c) => c.id === 'tls-cert');
  // TLS 1.3 required by 6.2.7; unknown (this PC cannot test it) stays for the admin to decide
  const tlsOk = tv && (tv.ok === false || tv.tls13 === false || tc?.ok === false ? false : tv.ok && tv.tls13 ? true : null);
  if (tlsOk != null) auto.tls = { ok: tlsOk, note: `${tv.note}${tc ? `\n${tc.note.split('\n').pop()}` : ''}`, fix: tv.fix || tc?.fix || 'เปิด TLS 1.3 และปิด TLS 1.0/1.1, SSL, RC4, DES' };
  const ports = (r.exposure || []).find((c) => c.id === 'ports');
  if (ports && ports.ok !== null) auto.ports = ports;

  $('c1info').replaceChildren(...INFO.filter(([k]) => k !== 'contact' || d.info.contact).map(([k, label, opt, multi]) => el('tr', {},
    td(label),
    td(multi ? checks(opt, d.info[k], (v) => { d.info[k] = v; save(); renderRest(); })
      : Array.isArray(opt) ? select(opt, d.info[k], (v) => { d.info[k] = v; save(); renderRest(); })
      : editable(d.info[k], (v) => { d.info[k] = v; save(); })))));

  $('c1impact').replaceChildren(...AREAS.map((area, i) => el('tr', {}, td(area),
    ...['C', 'I', 'A'].map((x) => td(select(LEVELS.map((l) => [l, l]), d.impact[i + x], (v) => { d.impact[i + x] = v; save(); renderRest(); }))))));

  function renderRest() {
    const level = overallLevel(d.impact, 12);
    auto.impact = level ? { ok: true, note: `ระดับผลกระทบ ${level}` } : undefined;
    $('level').textContent = level || 'ยังประเมินไม่ครบ (ระหว่างนี้แสดงข้อกำหนดทุกข้อ)';
    $('group').textContent = !d.info.type ? '-' : d.info.type === 'private' ? 'กลุ่ม 2 ส่งเสริมให้ปฏิบัติตาม' : 'กลุ่ม 1 ต้องปฏิบัติตาม';
    // หน้าที่รายงานตามคำถามที่พบบ่อยของ สกมช.
    $('duty').textContent = 'ประเมินตนเองอย่างน้อยปีละครั้ง และทุกครั้งที่ระบบเปลี่ยนแปลงสำคัญ ' + (level === 'สูง'
      ? 'ระดับสูง: เสนอรายงาน ค1 (และ ค2) ต่อผู้บริหารสูงสุดและหน่วยงานควบคุมหรือกำกับดูแล และส่งสำเนาให้ สกมช.'
      : level ? `ระดับ${level}: เสนอรายงาน ค1 (และ ค2) พร้อมหลักฐานต่อผู้บริหารสูงสุด และเก็บไว้ที่หน่วยงานเพื่อให้ สกมช. ตรวจสอบ` : '(ระบุระดับผลกระทบให้ครบเพื่อดูหน้าที่รายงาน)');

    const items = ncsaItems(d.info, level);
    $('scope').textContent = `ข้อกำหนด ${items.filter((i) => i.kind === 'req').length} ข้อ และข้อเสนอแนะ ${items.filter((i) => i.kind === 'rec').length} ข้อ (จากทั้งหมด ${NCSA_STD.length} รายการ)${items.some((i) => i.exempt) ? ` ข้อที่มีป้าย "ได้รับการยกเว้น" (ตาราง ค6 ระดับ${level}) กรอกได้แต่ไม่นับคะแนน` : ''}` + (items.length < NCSA_STD.length ? ' (ข้อที่ไม่แสดงไม่เกี่ยวข้องกับประเภทหน่วยงาน วัตถุประสงค์ หรือรูปแบบ hosting)' : '');
    const status = {};
    const update = () => {
      const sc = ncsaScore(items, status);
      $('conf').textContent = `${sc.pct}% (${sc.done}/${sc.total} ข้อกำหนด)`;
      $('confDetail').textContent = `ประเมินแล้ว ${sc.assessed}/${sc.total} ข้อกำหนด · ยังต้องปรับปรุง ${sc.todo.length} ข้อ · ข้อเสนอแนะ: ดำเนินการแล้ว ${sc.recDone}, อยู่ระหว่างดำเนินการ ${sc.recProg}, ยังไม่ได้ดำเนินการ ${sc.recTodo} จาก ${sc.recTotal} ข้อ · ได้รับการยกเว้น ${sc.exempt} ข้อ`;
      $('sumConf').textContent = `${sc.pct}% (${sc.done}/${sc.total} ข้อกำหนด) · ระดับผลกระทบ: ${level || 'ยังไม่ได้ประเมิน'}`;
      renderC2(sc.todo);
    };
    // automatic results are evidence; a failed check pre-selects "needs improvement" (also on the parent requirement), a pass is left for the admin to confirm
    const autoOf = (it) => (it.auto || []).map((k) => auto[k]).filter((x) => x && x.ok != null);
    const failedFix = {};
    for (const it of items) for (const x of autoOf(it).filter((x) => !x.ok)) (failedFix[it.parent || it.id] ??= []).push(x.fix);
    const pre = (it) => {
      const a = autoOf(it);
      if (it.id === '5.6.2' && a.length) return 'ดำเนินการแล้ว';
      if (a.some((x) => !x.ok) || (it.kind === 'req' && failedFix[it.id])) return it.kind === 'req' ? 'ยังต้องปรับปรุง' : 'ยังไม่ได้ดำเนินการ';
      return '';
    };
    let group = '';
    failedFixRef = failedFix;
    $('checklist').replaceChildren(...items.flatMap((it, n) => {
      const a = autoOf(it);
      status[it.id] = (d.st[it.id] === 'ต้องปรับปรุง' ? 'ยังต้องปรับปรุง' : d.st[it.id]) || pre(it);
      const sel = select((it.kind === 'req' ? ST_REQ : ST_REC).map((x) => [x, x]), status[it.id], (v) => { status[it.id] = d.st[it.id] = v; save(); update(); });
      const ev = d.ev[it.id] || (a.length ? 'ผลตรวจอัตโนมัติ: ' + a.map((x) => `${x.ok ? '✓' : '✗'} ${x.note || ''}`).join('\n') : '');
      const tags = [it.exempt && 'ได้รับการยกเว้น (ค6) · กรอกได้', it.note, it.when && 'เฉพาะบางหน่วยงาน'].filter(Boolean);
      const head = it.kind === 'req' && it.group !== group ? [el('tr', {}, el('td', { colSpan: 6, style: 'background:#f9fafb;font-weight:600', textContent: (group = it.group) }))] : [];
      return [...head, el('tr', it.kind === 'rec' ? { style: 'color:#374151' } : {}, td(String(n + 1)), td(it.sec), td(it.kind === 'rec' ? '↳ ' + it.text : it.text),
        td((it.kind === 'req' ? 'ข้อกำหนด' : 'ข้อเสนอแนะ') + (a.length ? ' · มีผลตรวจอัตโนมัติ' : ''), ...tags.flatMap((t) => [el('br'), el('span', { className: 'na', textContent: t })])), td(sel),
        td(editable(ev, (v) => { d.ev[it.id] = v; save(); })))];
    }));
    update();
  }

  let failedFixRef = {};
  function renderC2(todo) {
    const failedFix = failedFixRef;
    $('c2head').textContent = `เว็บไซต์: ${d.info.url || '-'}  หน่วยงาน: ${d.info.org || '-'}  วันที่ประเมิน: ${d.info.date || '-'}`;
    $('c2none').hidden = todo.length > 0;
    $('c2').replaceChildren(...todo.map((it, n) => {
      const c = (d.c2[it.id] ??= {});
      const field = (k, dflt) => editable(c[k] ?? dflt, (v) => { c[k] = v; save(); });
      return el('tr', {}, td(String(n + 1)), td(`${it.sec} ${it.text}`), td(field('cause')), td(field('fix', (failedFix[it.id] || []).filter(Boolean).join('\n') || undefined)),
        td(field('act')), td(field('owner')), td(field('due')));
    }));
  }

  renderRest();
}
