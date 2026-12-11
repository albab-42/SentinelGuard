// SentinelGuard service worker - on-device phishing classifier.
// The Random Forest (model/classifier.json) ships inside the extension: no network needed.

// Order of the 17 features exactly as in training (UCI columns 0-7, 9-16, 22).
var FEATURE_ORDER = [
  'IP Address', 'URL Length', 'Tiny URL', '@ Symbol', 'Redirecting using //',
  '(-) Prefix/Suffix in domain', 'No. of Sub Domains', 'HTTPS', 'Favicon', 'Port',
  "HTTPS in URL's domain part", 'Request URL', 'Anchor', 'Script & Link', 'SFH', 'mailto', 'iFrames'
];

var classifierPromise = null;

function loadClassifier() {
  if (!classifierPromise) {
    classifierPromise = fetch(chrome.runtime.getURL('model/classifier.json'))
      .then(function (r) {
        if (!r.ok) throw new Error('classifier.json HTTP ' + r.status);
        return r.json();
      })
      .then(function (clf) { return random_forest(clf); })
      .catch(function (e) { classifierPromise = null; throw e; });
  }
  return classifierPromise;
}

// features.js uses "1" = phishing-like; the UCI training data uses 1 = legitimate-like.
// Negating converts to the training convention (verified on the held-out test split).
function toModelVector(features) {
  return FEATURE_ORDER.map(function (name) { return -parseInt(features[name], 10) || 0; });
}

function classifyFeatures(rf, features) {
  var votes = rf.predict([toModelVector(features)])[0];   // [legitimateWins, winningVoteMass]
  var isPhish = !votes[0];                                  // class "1" = legitimate in training data
  var values = FEATURE_ORDER.map(function (n) { return features[n]; });
  var legitCount = values.filter(function (v) { return v === '-1'; }).length;
  return {
    isPhish: isPhish,
    legitimatePercent: Math.round((legitCount / values.length) * 100),
  };
}

function handlePageFeatures(message, sender) {
  if (!sender.tab || sender.frameId !== 0) return;   // top-level page only
  var tabId = sender.tab.id;
  loadClassifier().then(function (rf) {
    var verdict = classifyFeatures(rf, message.features);
    var record = {
      url: message.url,
      features: message.features,
      isPhish: verdict.isPhish,
      legitimatePercent: verdict.legitimatePercent,
      checkedAt: new Date().toISOString()
    };
    var item = {}; item['tab_' + tabId] = record;
    chrome.storage.session.set(item);
    if (verdict.isPhish) {
      chrome.tabs.sendMessage(tabId, { action: 'alert_user' }, function () { void chrome.runtime.lastError; });
    }
    if (typeof sendPageVerdict === 'function') sendPageVerdict(record);
  }).catch(function (e) { console.error('SentinelGuard: classification failed', e); });
}

chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
  if (message && message.type === 'page_features') {
    handlePageFeatures(message, sender);
    sendResponse({ received: true });
  }
});

chrome.tabs.onRemoved.addListener(function (tabId) {
  chrome.storage.session.remove('tab_' + tabId);
});

// A tab that starts loading something else must not keep showing the previous page's verdict
// (e.g. going from a checked site to chrome://settings or a PDF, which are never checked).
chrome.tabs.onUpdated.addListener(function (tabId, changeInfo) {
  if (changeInfo.status === 'loading') chrome.storage.session.remove('tab_' + tabId);   // re-checked when the page loads
});

// Exported for automated tests (Node); no effect in the browser.
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { toModelVector: toModelVector, classifyFeatures: classifyFeatures, FEATURE_ORDER: FEATURE_ORDER };
}
