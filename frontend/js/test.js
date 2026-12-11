// "Model test results": evaluates the bundled classifier on the bundled held-out test split.
// Positive class = PHISHING (label -1 in the UCI dataset). Note: the UCI data contains many
// duplicate rows, so this split overlaps the training data and the numbers are optimistic.
Promise.all([
  fetch(chrome.runtime.getURL('model/classifier.json')).then(function (r) { return r.json(); }),
  fetch(chrome.runtime.getURL('model/testdata.json')).then(function (r) { return r.json(); })
]).then(function (data) {
  var rf = random_forest(data[0]);
  var X = data[1].X_test.map(function (row) { return row.map(Number); });
  var y = data[1].y_test.map(Number);
  var pred = rf.predict(X);
  var tp = 0, fp = 0, fn = 0, tn = 0;
  pred.forEach(function (p, i) {
    var predictedPhish = !p[0], actualPhish = y[i] === -1;
    if (predictedPhish && actualPhish) tp++; else if (predictedPhish) fp++; else if (actualPhish) fn++; else tn++;
  });
  var precision = tp / (tp + fp), recall = tp / (tp + fn);
  document.getElementById('precision').textContent = precision.toFixed(4);
  document.getElementById('recall').textContent = recall.toFixed(4);
  document.getElementById('accuracy').textContent = (2 * precision * recall / (precision + recall)).toFixed(4);
  document.getElementById('counts').textContent = 'Test rows: ' + y.length + ' (TP ' + tp + ', FP ' + fp + ', FN ' + fn + ', TN ' + tn + ')';
}).catch(function (e) {
  document.getElementById('counts').textContent = 'Could not load the bundled model: ' + e;
});
