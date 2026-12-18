import { hostInfo } from './native.js';
const $ = (id) => document.getElementById(id);
const m = chrome.runtime.getManifest();
$('extId').textContent = chrome.runtime.id;
$('copy').onclick = () => navigator.clipboard.writeText(chrome.runtime.id).then(() => ($('copy').textContent = 'คัดลอกแล้ว'));
const full = (m.permissions || []).includes('debugger');
$('fullDebug').hidden = $('fullDnsbl').hidden = !full;

async function status() {
  const granted = await chrome.permissions.contains({ permissions: ['nativeMessaging'] });
  $('stepPerm').hidden = granted;
  if (!granted) { $('status').textContent = 'ยังไม่ได้อนุญาต Native Messaging (ข้อ 3.1)'; return; }
  const h = await hostInfo();
  $('status').innerHTML = '';
  const s = document.createElement('span');
  s.className = h && !h.error ? 'ok' : 'bad';
  s.textContent = h && !h.error ? `ติดตั้งแล้ว v${h.version} (${h.engine || `PowerShell ${h.ps}`}, ${h.os})${h.engine ? '' : ' มีรุ่นใหม่ที่เร็วกว่า ดาวน์โหลดด้านล่าง'}` : 'ยังไม่พบโปรแกรม (ทำข้อ 3.2 ถึง 3.5)';
  $('status').append(s);
}
// Only the optional build asks; the request needs a click and a full tab (a popup would close on the prompt).
$('perm').onclick = async () => {
  try { $('permOut').textContent = (await chrome.permissions.request({ permissions: ['nativeMessaging'] })) ? 'อนุญาตแล้ว' : 'ไม่ได้อนุญาต'; }
  catch (e) { $('permOut').textContent = e.message; }
  location.reload(); // sendNativeMessage appears only in pages loaded after the grant
};
status();
