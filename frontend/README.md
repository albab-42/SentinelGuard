## SentinelGuard browser extension (Manifest V3, Chrome / Edge)

Install: `chrome://extensions` → Developer mode → **Load unpacked** → select this `frontend` folder.
Pairing with the dashboard for the browsing log: see the main README, section 4.

* `js/features.js` - content script: computes 17 page features, shows the warning bar
* `js/background.js` - classifies pages with the bundled Random Forest (`model/classifier.json`)
* `js/traffic.js` - batched, token-authenticated browsing log to the local dashboard
* `plugin_ui.html` / `options.html` / `test.html` - popup, settings, model test results
