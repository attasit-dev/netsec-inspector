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

// The daily watch feature was removed (checks run only when the user clicks): drop its old list from storage.
chrome.runtime.onInstalled.addListener(() => chrome.storage.local.remove('watch'));
