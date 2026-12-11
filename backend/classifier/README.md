## Browser-extension Random Forest

`train_forest.py` trains the Random Forest used by the extension on the UCI *Phishing Websites* dataset
(`../dataset/dataset.arff`, the 17 features the extension can compute) and writes:

* `frontend/model/classifier.json` - the forest in the JSON format read by `frontend/js/randomforest.js`
* `frontend/model/testdata.json` - held-out rows for the extension's "Model test results" page
* `frontend/model/forest_metrics.json` - evaluation

The dataset has 11,055 rows but only 2,317 distinct feature patterns, so the split and cross-validation are
**grouped by pattern**: no test pattern was seen in training. Run from the project root:

    venv\Scripts\python backend\classifier\train_forest.py
