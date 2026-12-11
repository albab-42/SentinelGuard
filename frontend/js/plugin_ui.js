// Popup: shows the verdict for the active tab and the dashboard connection status.
var colors = { '-1': '#58bc8a', '0': '#e6c229', '1': '#ff8b66' };
var featureList = document.getElementById('features');
var scoreEl = document.getElementById('site_score');
var msgEl = document.getElementById('site_msg');
var circle = document.getElementById('res-circle');

function showUnavailable(text) {
  scoreEl.textContent = '--';
  circle.style.background = '#9aa5b1';
  msgEl.textContent = text;
  document.getElementById('score_hint').style.display = 'none';
}

chrome.tabs.query({ currentWindow: true, active: true }, function (tabs) {
  var tab = tabs && tabs[0];
  if (!tab) return showUnavailable('No active tab.');
  chrome.storage.session.get('tab_' + tab.id, function (items) {
    var record = items['tab_' + tab.id];
    // Stale record (tab moved to another site, e.g. via a single-page-app navigation) -> do not show it.
    var origin = function (u) { try { return new URL(u).origin; } catch (e) { return null; } };
    if (record && tab.url !== undefined && origin(record.url) !== origin(tab.url)) record = null;
    if (!record) {
      return showUnavailable('This page has not been checked (browser pages and local files are skipped). ' +
                             'Reload the page to check it.');
    }
    Object.keys(record.features).forEach(function (key) {
      var li = document.createElement('li');
      li.textContent = key;
      li.title = record.features[key] === '1' ? 'Phishing-like' : (record.features[key] === '0' ? 'Suspicious' : 'Looks legitimate');
      li.style.backgroundColor = colors[record.features[key]] || '#9aa5b1';
      featureList.appendChild(li);
    });
    scoreEl.textContent = record.legitimatePercent + '%';
    if (record.isPhish) {
      circle.style.background = '#ff8b66';
      msgEl.textContent = 'Warning: this page looks like a phishing site.';
    } else {
      circle.style.background = '#58bc8a';
      msgEl.textContent = 'No phishing signs found on this page.';
    }
  });
});

chrome.storage.local.get(['apiToken', 'backendUrl', 'loggingEnabled', 'lastSync'], function (s) {
  var el = document.getElementById('sync_status');
  var backend = (s.backendUrl || 'http://127.0.0.1:5000').replace(/\/+$/, '');
  document.getElementById('open_dashboard').addEventListener('click', function (e) {
    e.preventDefault();
    chrome.tabs.create({ url: backend + '/index' });
  });
  if (!s.apiToken) {
    el.textContent = 'Browsing log: not paired with the dashboard (open Settings).';
  } else if (s.loggingEnabled === false) {
    el.textContent = 'Browsing log: paused (Settings).';
  } else if (s.lastSync && !s.lastSync.ok) {
    el.textContent = 'Browsing log: dashboard not reachable' + (s.lastSync.status === 401 ? ' (token rejected - pair again).' : ' - is SentinelGuard running?');
    el.style.color = '#c0392b';
  } else {
    el.textContent = 'Browsing log: on' + (s.lastSync ? ' (last sync ' + new Date(s.lastSync.at).toLocaleTimeString() + ')' : '') + '.';
  }
});
