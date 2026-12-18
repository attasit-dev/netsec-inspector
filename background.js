import { gradeHeaders } from './lib.js';

// Records the main-frame response (headers + server IP) of every tab so the popup can grade it.
chrome.webRequest.onHeadersReceived.addListener(
  (d) => {
    if (d.type !== 'main_frame' || d.tabId < 0) return;
    const headers = {};
    for (const h of d.responseHeaders || []) {
      const k = h.name.toLowerCase();
      headers[k] = headers[k] ? headers[k] + '\n' + h.value : h.value;
    }
    chrome.storage.session.set({ ['tab' + d.tabId]: { url: d.url, status: d.statusCode, headers, ip: null } });
  },
  { urls: ['<all_urls>'], types: ['main_frame'] },
  ['responseHeaders', 'extraHeaders']
);

chrome.webRequest.onCompleted.addListener(
  async (d) => {
    if (d.type !== 'main_frame' || d.tabId < 0) return;
    const key = 'tab' + d.tabId;
    const rec = (await chrome.storage.session.get(key))[key];
    if (rec) chrome.storage.session.set({ [key]: { ...rec, ip: d.ip || null } });
  },
  { urls: ['<all_urls>'], types: ['main_frame'] }
);

chrome.tabs.onRemoved.addListener((id) => chrome.storage.session.remove('tab' + id));

// --- Daily watch: re-grade headers and check domain expiry of sites the user chose to follow ---
chrome.runtime.onInstalled.addListener(() => chrome.alarms.create('watch', { periodInMinutes: 24 * 60, delayInMinutes: 5 }));
chrome.runtime.onStartup.addListener(async () => { if (!(await chrome.alarms.get('watch'))) chrome.alarms.create('watch', { periodInMinutes: 24 * 60 }); });

const notify = (title, message) => chrome.notifications.create({ type: 'basic', iconUrl: 'icons/icon128.png', title, message });

async function checkSite(w) {
  const host = new URL(w.url).hostname;
  const r = await fetch(w.url, { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(15000) });
  const headers = {};
  r.headers.forEach((v, k) => { headers[k] = v; });
  const { grade } = gradeHeaders(r.url, headers);
  let expiry = null;
  try {
    const j = await (await fetch(`https://rdap.org/domain/${host.replace(/^www\./, '')}`, { signal: AbortSignal.timeout(15000) })).json();
    expiry = j.events?.find((e) => e.eventAction === 'expiration')?.eventDate?.slice(0, 10) || null;
  } catch { /* RDAP not available for every TLD */ }
  return { grade, expiry, at: new Date().toISOString() };
}

chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name !== 'watch') return;
  const { watch = [] } = await chrome.storage.local.get('watch');
  for (const w of watch) {
    const host = new URL(w.url).hostname;
    try {
      const now = await checkSite(w);
      if (w.last?.grade && w.last.grade !== now.grade) notify(`NetSec: ${host} เกรดเปลี่ยน`, `จาก ${w.last.grade} เป็น ${now.grade} เปิด extension เพื่อตรวจรายละเอียด`);
      const days = now.expiry ? Math.round((Date.parse(now.expiry) - Date.now()) / 864e5) : null;
      if (days !== null && days <= 30) notify(`NetSec: ${host} โดเมนใกล้หมดอายุ`, `หมดอายุ ${now.expiry} (อีก ${days} วัน)`);
      w.last = now;
    } catch { notify(`NetSec: เปิด ${host} ไม่ได้`, 'เว็บไม่ตอบในการตรวจรายวัน'); }
  }
  await chrome.storage.local.set({ watch });
});
