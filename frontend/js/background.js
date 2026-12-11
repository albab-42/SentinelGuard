var results = {};
var legitimatePercents = {};
var isPhish = {};

// Fetch the classifier data from a live source or storage
function fetchLive(callback) {
    fetch('C/\Users/PC\Documents/FYP/SentinelGuard/flask/static/classifier.json', {
    method: 'GET'
  })
    .then(function (response) {
      if (!response.ok) {
        throw response;
      }
      return response.json();
    })
    .then(function (data) {
      chrome.storage.local.set({ cache: data, cacheTime: Date.now() }, function () {
        callback(data);
      });
    });
}

// Fetch classifier from storage or fetch it live if not available
function fetchCLF(callback) {
  chrome.storage.local.get(['cache', 'cacheTime'], function (items) {
    if (items.cache && items.cacheTime) {
      return callback(items.cache);
    }
    fetchLive(callback);
  });
}

// Perform phishing classification using Random Forest
function classify(tabId, result) {
  var legitimateCount = 0;
  var suspiciousCount = 0;
  var phishingCount = 0;

  // Count phishing, suspicious, and legitimate URLs
  for (var key in result) {
    if (result[key] == "1") phishingCount++;
    else if (result[key] == "0") suspiciousCount++;
    else legitimateCount++;
  }

  legitimatePercents[tabId] = (legitimateCount / (phishingCount + suspiciousCount + legitimateCount)) * 100;

  // Only classify if we have a non-empty result
  if (Object.keys(result).length !== 0) {
    var X = [];
    X[0] = [];

    for (var key in result) {
      X[0].push(parseInt(result[key]));
    }

    console.log('Results:', result);
    console.log('Feature Vector:', X);

    fetchCLF(function (clf) {
      var rf = random_forest(clf);
      var y = rf.predict(X);
      console.log('Random Forest Prediction:', y[0]);

      // Determine phishing status based on model prediction
      if (y[0][0]) {
        isPhish[tabId] = true;
      } else {
        isPhish[tabId] = false;
      }

      chrome.storage.local.set({
        'results': results,
        'legitimatePercents': legitimatePercents,
        'isPhish': isPhish
      });

      // Alert user if phishing is detected
      if (isPhish[tabId]) {
        chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
          chrome.tabs.sendMessage(tabs[0].id, { action: "alert_user" }, function (response) {
            console.log('User alerted');
          });
        });
      }
    });
  }
}

// Listen for messages from content scripts and perform classification
chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  results[sender.tab.id] = request;
  classify(sender.tab.id, request);
  sendResponse({ received: "result" });
});
