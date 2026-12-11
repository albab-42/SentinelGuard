## Datasets

| File | Used by | Source |
|---|---|---|
| `dataset.arff` | extension Random Forest (`../classifier/train_forest.py`) | UCI Phishing Websites |
| `emails.csv` | email model | Enron spam/ham (V. Kaminski mailbox) |
| `urldata.csv` | URL model (`../url_model/train_url_model.py`) | labelled good/bad URLs |
| `spam_assassin.csv` | `flask/seed_metadata.py` (known-bad senders) | SpamAssassin spam with headers |
| `nazario/`, `spamassassin/`, `phishing_email/` | email model | downloaded by `../download_datasets.py` (git-ignored) |

Licences and credits: see the main README, section 11.
