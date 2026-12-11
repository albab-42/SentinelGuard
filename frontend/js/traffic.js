// SentinelGuard service worker - browsing log sent to YOUR local dashboard only.
// Settings (options page): backendUrl, apiToken, loggingEnabled. Nothing is sent until paired.
// What is sent per request: URL, method, resource type, status code, time, initiating site.
// NOT sent: cookies, request/response bodies, page titles, form data.

var DEFAULT_BACKEND = 'http://127.0.0.1:5000';
var FLUSH_INTERVAL_MS = 5000;
var MAX_BATCH = 200;
var MAX_QUEUE = 2000;
var queue = [];
var flushing = false;
var settingsCache = null;

function getSettings() {
  if (settingsCache) return Promise.resolve(settingsCache);
  return chrome.storage.local.get(['backendUrl', 'apiToken', 'loggingEnabled']).then(function (s) {
    settingsCache = {
      backendUrl: (s.backendUrl || DEFAULT_BACKEND).replace(/\/+$/, ''),
      apiToken: s.apiToken || '',
      loggingEnabled: s.loggingEnabled !== false
    };
    return settingsCache;
  });
}

chrome.storage.onChanged.addListener(function (changes, area) {
  if (area === 'local' && (changes.backendUrl || changes.apiToken || changes.loggingEnabled)) settingsCache = null;
});

function isOwnTraffic(url, backendUrl) {
  return url.indexOf(backendUrl) === 0 || /^(chrome|chrome-extension|edge|about|data|blob):/i.test(url);
}

function apiPost(path, body) {
  return getSettings().then(function (s) {
    if (!s.apiToken) return null;
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, 8000);
    return fetch(s.backendUrl + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + s.apiToken },
      body: JSON.stringify(body),
      signal: controller.signal
    }).then(function (r) {
      clearTimeout(timer);
      chrome.storage.local.set({ lastSync: { ok: r.ok, status: r.status, at: new Date().toISOString() } });
      return r;
    }).catch(function (e) {
      clearTimeout(timer);
      chrome.storage.local.set({ lastSync: { ok: false, status: 0, error: String(e), at: new Date().toISOString() } });
      throw e;
    });
  });
}

function flush() {
  if (flushing || queue.length === 0) return;
  flushing = true;
  var batch = queue.splice(0, MAX_BATCH);
  apiPost('/api/capture', { events: batch })
    .then(function (r) {
      if (r && !r.ok && r.status >= 500) queue = batch.concat(queue).slice(0, MAX_QUEUE); // retry later
    })
    .catch(function () { queue = batch.concat(queue).slice(0, MAX_QUEUE); })
    .then(function () { flushing = false; });
}

setInterval(flush, FLUSH_INTERVAL_MS);

chrome.webRequest.onCompleted.addListener(function (details) {
  getSettings().then(function (s) {
    if (!s.apiToken || !s.loggingEnabled || isOwnTraffic(details.url, s.backendUrl)) return;
    queue.push({
      url: details.url,
      method: details.method,
      type: details.type,
      status: details.statusCode,
      ip: details.ip || '',
      initiator: details.initiator || '',
      timestamp: new Date(details.timeStamp).toISOString(),
      fromCache: !!details.fromCache
    });
    if (queue.length > MAX_QUEUE) queue.splice(0, queue.length - MAX_QUEUE);   // drop oldest
    if (queue.length >= MAX_BATCH) flush();
  });
}, { urls: ['<all_urls>'] });

// Called by background.js after each page is classified.
function sendPageVerdict(record) {
  getSettings().then(function (s) {
    if (!s.apiToken || isOwnTraffic(record.url, s.backendUrl)) return;
    apiPost('/api/page_verdict', {
      url: record.url,
      is_phishing: record.isPhish,
      legitimate_percent: record.legitimatePercent,
      features: record.features,
      checked_at: record.checkedAt
    }).catch(function () { /* dashboard offline - verdict still shown in the popup */ });
  });
}
