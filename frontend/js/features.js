// SentinelGuard content script: extracts 17 URL/page features and sends them to the extension.
// Nothing from the page leaves the browser here - only the 17 values go to the service worker.
//
// Display convention used in this file and the popup:  "1" = phishing-like, "0" = suspicious,
// "-1" = legitimate-like. (The training dataset uses the OPPOSITE signs; background.js converts.)
(function () {
  'use strict';

  function escapeRegExp(text) {
    return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  // Share (0-100) of resource links that point to another site. No links at all -> 0 (not suspicious).
  function externalShare(values, isLocal) {
    var local = 0, external = 0;
    values.forEach(function (v) {
      if (!v) return;
      if (isLocal(v)) local++; else external++;
    });
    var total = local + external;
    return total === 0 ? 0 : (external / total) * 100;
  }

  function computeFeatures(doc, loc) {
    var result = {};
    var url = loc.href;
    var host = loc.hostname;
    var onlyDomain = host.replace(/^www\./, '');
    var domainPattern = new RegExp(escapeRegExp(onlyDomain), 'i');   // no 'g' flag: test() stays stateless
    var sameSite = function (v) {
      return domainPattern.test(v) || (v.charAt(0) === '/' && v.charAt(1) !== '/') ||
             (!/^[a-z][a-z0-9+.-]*:/i.test(v) && v.charAt(0) !== '/');   // relative paths are local
    };
    var attrs = function (tag, attr) {
      return Array.prototype.map.call(doc.getElementsByTagName(tag), function (el) { return el.getAttribute(attr); });
    };

    // 1. IP address used as host (dotted decimal or hex)
    var ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/;
    var hexIp = /^(0x[0-9a-f]{1,2}\.){3}0x[0-9a-f]{1,2}$/i;
    result['IP Address'] = (ipv4.test(host) || hexIp.test(host) || host.charAt(0) === '[') ? '1' : '-1';

    // 2. URL length
    result['URL Length'] = url.length < 54 ? '-1' : (url.length <= 75 ? '0' : '1');

    // 3. Very short domain (proxy for URL-shortener services)
    result['Tiny URL'] = onlyDomain.length < 7 ? '1' : '-1';

    // 4. '@' in URL
    result['@ Symbol'] = url.indexOf('@') !== -1 ? '1' : '-1';

    // 5. '//' redirect after the scheme
    result['Redirecting using //'] = url.lastIndexOf('//') > 7 ? '1' : '-1';

    // 6. '-' in domain
    result['(-) Prefix/Suffix in domain'] = host.indexOf('-') !== -1 ? '1' : '-1';

    // 7. Number of sub-domains
    var dots = (onlyDomain.match(/\./g) || []).length;
    result['No. of Sub Domains'] = dots <= 1 ? '-1' : (dots === 2 ? '0' : '1');

    // 8. HTTPS
    result['HTTPS'] = loc.protocol === 'https:' ? '-1' : '1';

    // 10. Favicon loaded from another site
    var favicon = null;
    Array.prototype.forEach.call(doc.getElementsByTagName('link'), function (el) {
      var rel = (el.getAttribute('rel') || '').toLowerCase();
      if (rel === 'icon' || rel === 'shortcut icon') favicon = el.getAttribute('href');
    });
    result['Favicon'] = (!favicon || sameSite(favicon) || /^data:/i.test(favicon)) ? '-1' : '1';

    // 11. Non-standard port
    result['Port'] = (loc.port && ['80', '443', ''].indexOf(loc.port) === -1) ? '1' : '-1';

    // 12. "https" inside the domain name itself
    result["HTTPS in URL's domain part"] = /https/i.test(onlyDomain) ? '1' : '-1';

    // 13. Images loaded from other sites
    var req = externalShare(attrs('img', 'src'), sameSite);
    result['Request URL'] = req < 22 ? '-1' : (req < 61 ? '0' : '1');

    // 14. Anchors pointing elsewhere ('#' and javascript: count as non-local, as in the dataset)
    var anchors = attrs('a', 'href').filter(Boolean);
    var anchorShare = externalShare(anchors, function (v) {
      return v.charAt(0) !== '#' && !/^javascript:/i.test(v) && sameSite(v);
    });
    result['Anchor'] = anchorShare < 31 ? '-1' : (anchorShare <= 67 ? '0' : '1');

    // 15. <script src> and <link href> from other sites
    var links = externalShare(attrs('script', 'src').concat(attrs('link', 'href')), sameSite);
    result['Script & Link'] = links < 17 ? '-1' : (links <= 81 ? '0' : '1');

    // 16. Server form handler: empty / about:blank -> phishing-like, other site -> suspicious
    var sfh = '-1';
    Array.prototype.forEach.call(doc.getElementsByTagName('form'), function (form) {
      var action = (form.getAttribute('action') || '').trim();
      if (action === '' || action === 'about:blank') sfh = '1';
      else if (sfh !== '1' && !sameSite(action)) sfh = '0';
    });
    result['SFH'] = sfh;

    // 17. Form submitting to e-mail
    var mailto = attrs('form', 'action').some(function (a) { return a && /^mailto:/i.test(a); });
    result['mailto'] = mailto ? '1' : '-1';

    // 23. iFrames
    result['iFrames'] = doc.getElementsByTagName('iframe').length > 0 ? '1' : '-1';

    return result;
  }

  function showWarningBanner(message) {
    if (document.getElementById('sentinelguard-warning')) return;
    var bar = document.createElement('div');
    bar.id = 'sentinelguard-warning';
    bar.setAttribute('role', 'alert');
    // 'all:initial' first: the page's own CSS (e.g. button{width:100%}) must not reshape the warning.
    bar.style.cssText = 'all:initial;display:block;position:fixed;top:0;left:0;right:0;z-index:2147483647;' +
      'background:#c0392b;color:#fff;font:15px/1.4 Arial,sans-serif;padding:10px 48px 10px 16px;' +
      'box-shadow:0 2px 6px rgba(0,0,0,.4);text-align:left;';
    bar.textContent = message;
    var close = document.createElement('button');
    close.textContent = '×';
    close.setAttribute('aria-label', 'Dismiss warning');
    close.style.cssText = 'all:initial;position:absolute;right:12px;top:50%;transform:translateY(-50%);width:auto;' +
      'color:#fff;font:24px/1 Arial,sans-serif;cursor:pointer;padding:4px;';
    close.addEventListener('click', function () { bar.remove(); });
    bar.appendChild(close);
    (document.body || document.documentElement).appendChild(bar);
  }

  // Exported for automated tests (Node); no effect in the browser.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { computeFeatures: computeFeatures, escapeRegExp: escapeRegExp };
    return;
  }

  try {
    chrome.runtime.sendMessage({ type: 'page_features', url: location.href, features: computeFeatures(document, location) });
  } catch (e) { /* extension reloaded - ignore */ }

  chrome.runtime.onMessage.addListener(function (request) {
    if (request && request.action === 'alert_user') {
      showWarningBanner('SentinelGuard warning: this page shows signs of a phishing site. ' +
        'Do not enter passwords or payment details unless you are sure it is genuine.');
    }
  });
})();
