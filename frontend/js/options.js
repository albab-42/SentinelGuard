var DEFAULT_BACKEND = 'http://127.0.0.1:5000';
var $ = function (id) { return document.getElementById(id); };

chrome.storage.local.get(['backendUrl', 'apiToken', 'loggingEnabled'], function (s) {
  $('backendUrl').value = s.backendUrl || DEFAULT_BACKEND;
  $('apiToken').value = s.apiToken || '';
  $('loggingEnabled').checked = s.loggingEnabled !== false;
});

function setStatus(text, ok) {
  $('status').textContent = text;
  $('status').className = ok ? 'ok' : 'err';
}

$('save').addEventListener('click', function () {
  var backendUrl = ($('backendUrl').value.trim() || DEFAULT_BACKEND).replace(/\/+$/, '');
  var apiToken = $('apiToken').value.trim();
  if (!/^https?:\/\/[^\s/]+$/i.test(backendUrl)) return setStatus('Dashboard address must look like http://127.0.0.1:5000', false);
  chrome.storage.local.set({ backendUrl: backendUrl, apiToken: apiToken, loggingEnabled: $('loggingEnabled').checked }, function () {
    if (!apiToken) return setStatus('Saved. Browsing log is off until a pairing token is entered.', true);
    setStatus('Saved - testing connection...', true);
    fetch(backendUrl + '/api/ping', { headers: { 'Authorization': 'Bearer ' + apiToken } })
      .then(function (r) {
        if (r.ok) setStatus('Connected to the SentinelGuard dashboard. Browsing log is ' + ($('loggingEnabled').checked ? 'on.' : 'paused.'), true);
        else if (r.status === 401) setStatus('The dashboard rejected this token. Create a new one with "Pair browser extension".', false);
        else setStatus('Dashboard answered with HTTP ' + r.status + '.', false);
      })
      .catch(function () { setStatus('Could not reach ' + backendUrl + ' - is SentinelGuard running?', false); });
  });
});
