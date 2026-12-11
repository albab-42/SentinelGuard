// Service-worker entry point (Manifest V3).
// randomforest.js - evaluates the exported scikit-learn Random Forest
// traffic.js      - batched, token-authenticated browsing log to the local dashboard
// background.js   - page classification, per-tab results, warnings
try {
  importScripts('randomforest.js', 'traffic.js', 'background.js');
} catch (e) {
  console.error('SentinelGuard: error loading background scripts:', e);
}
