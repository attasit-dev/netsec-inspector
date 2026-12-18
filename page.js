// Checks on the page HTML (static HTML as served; scripts added later by JavaScript are not seen).
import { analyzeCsp, corsCheck, detectLibs, regDomain } from './lib.js';

const TRACKERS = /google-analytics|googletagmanager|doubleclick|facebook\.net|connect\.facebook|hotjar|clarity\.ms|analytics\.tiktok|tiktok\.com|static\.ads-twitter|snap\.licdn|yandex|mixpanel|segment\.(io|com)|line-scdn|scdn\.line-apps/i;
const site = regDomain; // abc.go.th and xyz.go.th are different sites
const short = (list, n = 6) => list.slice(0, n).join('\n') + (list.length > n ? `\n… อีก ${list.length - n} รายการ` : '');

export function analyzePage(html, pageUrl, headers) {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const base = new URL(pageUrl);
  const abs = (u) => { try { return new URL(u, base); } catch { return null; } };
  const https = base.protocol === 'https:';
  const out = [...analyzeCsp(headers['content-security-policy'] || '')];

  const res = [...doc.querySelectorAll('script[src], link[rel~="stylesheet"][href], img[src], iframe[src], audio[src], video[src], source[src], embed[src], object[data]')]
    .map((e) => abs(e.getAttribute('src') || e.getAttribute('href') || e.getAttribute('data'))).filter(Boolean);
  const mixed = https ? res.filter((u) => u.protocol === 'http:').map((u) => u.href) : [];
  out.push({ id: 'mixed', name: 'Mixed content', ok: !https ? null : !mixed.length, note: !https ? 'หน้านี้ไม่ใช่ HTTPS' : mixed.length ? `โหลดผ่าน http ${mixed.length} รายการ\n${short(mixed)}` : 'ไม่พบ',
    fix: 'เปลี่ยนลิงก์ทรัพยากรเป็น https:// หรือเพิ่ม CSP upgrade-insecure-requests' });

  const ext = [...doc.querySelectorAll('script[src], link[rel~="stylesheet"][href]')].filter((e) => {
    const u = abs(e.getAttribute('src') || e.getAttribute('href')); return u && site(u.hostname) !== site(base.hostname);
  });
  const noSri = ext.filter((e) => !e.hasAttribute('integrity')).map((e) => e.getAttribute('src') || e.getAttribute('href'));
  out.push({ id: 'sri', name: 'SRI (integrity ของไฟล์จาก CDN)', ok: ext.length ? !noSri.length : null, note: ext.length ? (noSri.length ? `ไม่มี integrity ${noSri.length} จาก ${ext.length} ไฟล์\n${short(noSri)}` : 'ครบทุกไฟล์') : 'ไม่มี script/CSS จากโดเมนอื่น',
    fix: 'เพิ่ม integrity="sha384-..." crossorigin="anonymous" ให้ script/CSS จาก CDN (ไฟล์ที่เปลี่ยนตลอด เช่น Google Tag Manager ใส่ไม่ได้ ให้ยกเว้น)' });

  const third = [...new Set([...doc.querySelectorAll('script[src]')].map((e) => abs(e.getAttribute('src'))).filter((u) => u && site(u.hostname) !== site(base.hostname)).map((u) => u.hostname))];
  const trackers = third.filter((h) => TRACKERS.test(h));
  out.push({ id: 'third', name: 'Third-party script', ok: null, note: third.length ? `${third.length} โดเมน${trackers.length ? ` (tracker ${trackers.length})` : ''}\n${short(third, 10)}` : 'ไม่มี', fix: null, trackers });

  const forms = [...doc.querySelectorAll('form')];
  const badForms = forms.filter((f) => {
    const a = abs(f.getAttribute('action') || pageUrl);
    const pw = f.querySelector('input[type=password]');
    return a && ((https && a.protocol === 'http:') || (pw && (a.protocol === 'http:' || site(a.hostname) !== site(base.hostname))));
  }).map((f) => f.getAttribute('action') || '(หน้านี้)');
  out.push({ id: 'form', name: 'ฟอร์มส่งข้อมูลปลอดภัย', ok: forms.length ? !badForms.length : null, note: forms.length ? (badForms.length ? `ฟอร์มส่งไป http หรือรหัสผ่านส่งไปโดเมนอื่น\n${short(badForms)}` : `${forms.length} ฟอร์ม ส่งผ่าน HTTPS`) : 'ไม่มีฟอร์ม',
    fix: 'ให้ทุกฟอร์มส่งไป https:// ของโดเมนตัวเอง โดยเฉพาะฟอร์มที่มีรหัสผ่าน' });

  out.push(corsCheck(headers));
  for (const c of out) if (c.ok !== false) c.fix = null;
  const libs = detectLibs([...doc.querySelectorAll('script[src]')].map((e) => abs(e.getAttribute('src'))?.href).filter(Boolean));
  return { checks: out, libs, trackers };
}
