<div align="center">

<img src="docs/logo.png" alt="SentinelGuard logo" width="150"/>

# SentinelGuard

**A local-first anti-phishing toolkit: a browser extension plus a personal security dashboard for your inbox,
your browsing and suspicious files.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6-F7931E?logo=scikitlearn&logoColor=white)
![Extension](https://img.shields.io/badge/Chrome%20%2F%20Edge-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white)
![Storage](https://img.shields.io/badge/storage-local%20SQLite-003B57?logo=sqlite&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)

Final Year Project S24-038-D · BS Cyber Security · FAST-NUCES (2024–25) · [Project report](docs/report/FYP1-FinalReport-S24-038-D-SentinelGuard.pdf)

<img src="docs/screenshots/dashboard.jpg" alt="SentinelGuard dashboard" width="860"/>

</div>

---

SentinelGuard runs **entirely on your own computer**. It has two parts:

* **A browser extension (Chrome / Edge)** that checks every website you open with an on-device model, warns you on
  phishing-looking pages, and (once paired) logs your browsing to your own dashboard.
* **A local dashboard (Flask)** that analyses your **Gmail** and **Outlook** inbox, checks links, files and hashes,
  and shows alerts, logs and statistics.

Nothing is sent to a cloud service of ours. The only outside services are the ones you connect yourself: Google or
Microsoft (to read your mailbox, read-only) and, optionally, VirusTotal (file, hash and URL lookups).

### Highlights

| | |
|---|---|
| 📧 **Email analysis** | Every email gets three independent checks: a content model, sender authentication (SPF / DKIM / DMARC, spoofing, known-bad senders) and link checks. The verdict comes with its reasons. |
| 🌐 **Website protection** | The extension extracts 17 page features and classifies them with a Random Forest **inside the browser**. Phishing pages get a red warning bar. |
| 🔗 **URL model** | A character n-gram model scores every link and every visited address, and catches look-alike domains (e.g. `northbridge-secure-verify.com`). |
| 🦠 **Malware check** | File, hash and URL lookups on VirusTotal. Files are hashed first and processed in memory only. |
| 🔒 **Private by design** | One local SQLite database, read-only mailbox access, CSRF protection, a hashed extension pairing token, bound to 127.0.0.1. |
| 📊 **Honest evaluation** | Models were retrained and tested on data they never saw (grouped and time-based splits). See [Model results](#6-model-results). |

---

## Screenshots

| Email analysis with reasons | Phishing warning in the browser |
|---|---|
| <img src="docs/screenshots/email-logs.jpg" alt="Email logs" width="420"/> | <img src="docs/screenshots/extension-warning.jpg" alt="Extension warning banner" width="420"/> |
| **Browsing log with page and address checks** | **Alerts** |
| <img src="docs/screenshots/url-logs.jpg" alt="URL logs" width="420"/> | <img src="docs/screenshots/alerts.jpg" alt="Alerts" width="420"/> |
| **VirusTotal hash lookup (EICAR test file)** | **Manual check of a pasted message** |
| <img src="docs/screenshots/scan-result.jpg" alt="Scan result" width="420"/> | <img src="docs/screenshots/manual-check.jpg" alt="Manual check" width="420"/> |

<details>
<summary>More screenshots: extension popup, pairing, header metadata, malware check, login</summary>

| Extension popup | Pairing the extension |
|---|---|
| <img src="docs/screenshots/extension-popup.jpg" alt="Extension popup" width="260"/> | <img src="docs/screenshots/extension-options.jpg" alt="Extension options" width="420"/> |
| **Email header metadata** | **Malware check** |
| <img src="docs/screenshots/metadata-logs.jpg" alt="Metadata logs" width="420"/> | <img src="docs/screenshots/malware-check.jpg" alt="Malware check" width="420"/> |
| **Login** | |
| <img src="docs/screenshots/login.jpg" alt="Login" width="420"/> | |

</details>

<sub>Screenshots come from a real run with sample data: fictional senders and domains, and a local test page.</sub>

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser["Your browser"]
        EXT["SentinelGuard extension<br/>page features + Random Forest"]
    end
    subgraph PC["Your computer (127.0.0.1)"]
        APP["Flask dashboard"]
        EM["Email content model"]
        UM["URL model"]
        DB[("SQLite<br/>local database")]
        APP --- EM
        APP --- UM
        APP --- DB
    end
    GM["Gmail API"] -- "read-only OAuth" --> APP
    OL["Microsoft Graph<br/>(Outlook)"] -- "read-only OAuth" --> APP
    EXT -- "paired: browsing log,<br/>page verdicts" --> APP
    APP -- "hashes, files, URLs<br/>(optional)" --> VT["VirusTotal"]
```

---

## Contents
1. [Quick start](#1-quick-start)
2. [Connecting Gmail](#2-connecting-gmail)
3. [Connecting Outlook](#3-connecting-outlook)
4. [Installing the browser extension](#4-installing-the-browser-extension)
5. [How the detection works](#5-how-the-detection-works)
6. [Model results](#6-model-results)
7. [Privacy and security](#7-privacy-and-security)
8. [Retraining the models](#8-retraining-the-models)
9. [Project structure](#9-project-structure)
10. [Limitations](#10-limitations)
11. [Credits and licences](#11-credits-and-licences)

---

## 1. Quick start

Requirements: Windows 10/11, **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/), tick
*Add python.exe to PATH*), Chrome or Edge.

```powershell
cd SentinelGuard
powershell -ExecutionPolicy Bypass -File .\setup.ps1    # one time: creates venv, installs packages, creates flask\.env
.\start.ps1                                              # starts the app and opens http://localhost:5000
```

On the first start, click **Create the account**. SentinelGuard has **one dedicated user per installation**: after
the first account is created, registration closes. Log in, and the dashboard opens.

Everything works without any keys. These are optional:

| Feature | Needs | Where |
|---|---|---|
| File & URL scanning with VirusTotal | free API key from [virustotal.com](https://www.virustotal.com/gui/my-apikey) | `flask\.env` → `VIRUSTOTAL_API_KEY=` |
| Gmail | a Google OAuth client file | [section 2](#2-connecting-gmail) |
| Outlook / Microsoft 365 | an Azure app registration | [section 3](#3-connecting-outlook) |
| Browsing log | pairing the extension | [section 4](#4-installing-the-browser-extension) |

Other platforms: `python -m venv venv`, `venv/bin/pip install -r requirements.txt`, `venv/bin/python flask/setup_env.py`,
then `cd flask && ../venv/bin/python app.py`.

Settings in `flask\.env` (see `flask\.env.example`): `SECRET_KEY` (created by setup), `VIRUSTOTAL_API_KEY`,
`GOOGLE_CLIENT_SECRETS_FILE`, `MS_CLIENT_ID`, `MS_CLIENT_SECRET`, `MS_TENANT`, `SENTINELGUARD_DB`, `PORT`, `FLASK_DEBUG`.
**`flask\.env` and `flask\client_secret.json` hold secrets and are git-ignored. Never commit them.**

---

## 2. Connecting Gmail

SentinelGuard asks Google only for **read-only** access (`gmail.readonly`).

1. Open [console.cloud.google.com](https://console.cloud.google.com/) → project picker → **New project** → name it
   `SentinelGuard` → **Create**.
2. **APIs & Services → Library** → search **Gmail API** → **Enable**.
3. **APIs & Services → OAuth consent screen** (Google Auth Platform → *Branding / Audience*):
   * User type **External**, app name `SentinelGuard`, your email as support and developer contact → **Save**.
   * **Audience → Test users → Add users** → add the Gmail address(es) you want to check.
     (While the app is in *Testing*, only these accounts can connect.)
   * **Data access → Add or remove scopes** → add `https://www.googleapis.com/auth/gmail.readonly` → **Update** → **Save**.
4. **APIs & Services → Credentials → Create credentials → OAuth client ID**
   * Application type **Web application**, name `SentinelGuard local`.
   * **Authorised redirect URIs** → add both:
     `http://localhost:5000/oauth2callback` and `http://127.0.0.1:5000/oauth2callback`
   * **Create** → **Download JSON**.
5. Save the downloaded file as **`flask\client_secret.json`** (or point `GOOGLE_CLIENT_SECRETS_FILE` at it).
6. Restart SentinelGuard → dashboard → **Connect Gmail** → choose your account → allow read-only access.
   Google shows "Google hasn't verified this app" for apps in testing: click **Continue**. This is your own app.

The mailbox stays connected across restarts (offline access). **Disconnect** on the dashboard deletes the tokens and that
mailbox's stored results from this computer. You can also revoke access at
[myaccount.google.com/permissions](https://myaccount.google.com/permissions).

---

## 3. Connecting Outlook

Works with Outlook.com / Hotmail and work or school Microsoft 365 accounts. Permissions are **read-only**
(`Mail.Read`, `User.Read`, `offline_access`).

1. Open [portal.azure.com](https://portal.azure.com/) (sign in with any Microsoft account; no subscription or payment
   needed) → search **App registrations** → **New registration**.
   * Name: `SentinelGuard`
   * Supported account types: **Accounts in any organizational directory and personal Microsoft accounts**
   * Redirect URI: platform **Web**, URI **`http://localhost:5000/oauth2callback`**
   * **Register**.
2. On the app's **Overview** page, copy the **Application (client) ID**.
3. **Certificates & secrets → Client secrets → New client secret** → description `local`, expiry of your choice →
   **Add** → copy the **Value** right away (it is shown once).
4. **API permissions → Add a permission → Microsoft Graph → Delegated permissions** → tick **Mail.Read**,
   **User.Read** and **offline_access** → **Add permissions**.
5. Add to `flask\.env`:
   ```
   MS_CLIENT_ID=<Application (client) ID>
   MS_CLIENT_SECRET=<client secret Value>
   MS_TENANT=common
   ```
6. Restart SentinelGuard, open the dashboard at **http://localhost:5000** (Microsoft accepts plain-http sign-in only
   for `localhost`, not `127.0.0.1`), log in → **Connect Outlook** → sign in → **Accept**.

Work and school accounts may need an administrator to allow the app. When the client secret expires, create a new
one (step 3) and update `MS_CLIENT_SECRET`.

---

## 4. Installing the browser extension

1. Open `chrome://extensions` (or `edge://extensions`) → switch on **Developer mode**.
2. **Load unpacked** → select the **`SentinelGuard\frontend`** folder.
3. Pin the SentinelGuard icon. Its popup shows the verdict for the current page.

The phishing check works immediately and **offline**: the model ships inside the extension.

**Browsing log (optional).** To keep a log of every visited address in your dashboard:

1. Dashboard → **Pair browser extension** → **Create token** → copy the token (shown once).
2. Extension popup → **Settings** → dashboard address `http://127.0.0.1:5000` (or `http://localhost:5000`) → paste the
   token → **Save and test connection**.

Logged per request: address, method, type, status code, server IP, time, and the page verdict. **Never logged:**
cookies, page content, form data, passwords. The log goes only to your local dashboard. **Unpair** revokes the token.

---

## 5. How the detection works

### Emails (Gmail and Outlook)
Each email gets three independent checks, and the verdict combines them:

| Check | What it does |
|---|---|
| **Content model** | TF-IDF + logistic regression on subject and body. It says how much the text reads like spam/phishing, and which words pushed it there. |
| **Sender checks** | SPF / DKIM / DMARC results recorded by the receiving mail server, display-name spoofing, known-bad senders (seed with `flask\seed_metadata.py`). The sender counts as *verified* on a DMARC pass, or on a DKIM pass from the same organisation. |
| **Link checks** | Every link, including the real target hidden behind link text, is scored by the URL model and checked against a list of well-known sites. The sender's own domain is checked too, to catch look-alike domains. |

Phishing deliberately imitates genuine notifications, so the content model alone also fires on real ones (sign-in
alerts, order confirmations). The combination handles this:

* **Phishing**: authentication fails, a link or the sender domain looks malicious, or phishy content comes from an **unverified** sender.
* **Suspicious**: phishy content from a verified but unknown sender, or a verified sender whose links lead to unrelated sites.
* **Safe**: no warning signs, or phishy-sounding content from a verified, well-known organisation whose links stay on its own sites.

Every result lists its reasons in the email log. Flagged emails create alerts. The full email body is **never stored**.

### Websites (extension)
`features.js` computes 17 features of the open page (IP-address host, `@` in the address, HTTPS, external favicon,
share of external links/images/scripts, form targets, iframes, …). A Random Forest running inside the extension
classifies them, and phishing pages get a red warning bar. When paired, the dashboard also scores each visited page's
address with the URL model and raises at most one alert per suspicious site per day.

### Files and URLs (VirusTotal)
The **Malware Check** page has three tabs:

* **File** - computes the file's SHA-256 and asks VirusTotal about it first; only unknown files are uploaded (max 32 MB).
  The file is handled in memory and never written to disk. Results are cached locally.
* **Hash** - looks up an MD5, SHA-1 or SHA-256 hash without needing the file.
* **URL** - uses VirusTotal's existing report for the address when there is one (instant), otherwise submits a new scan.
  The local URL model's opinion is always shown as well, and is still given when no VirusTotal key is configured.

A free VirusTotal key allows 4 requests per minute; the page says so when the limit is reached.

---

## 6. Model results

All figures are on data the model **did not train on**. The evaluation was designed to avoid the usual ways these
numbers get inflated. Full details are in `flask\models\*_metrics.json` and `frontend\model\forest_metrics.json`.

**Email content model:** 27,862 emails after removing duplicates and contradictory rows, from four sources: Enron
(Kaminski) spam/ham, a Kaggle phishing-email set, **real phishing 2015–2025 (Nazario corpus)**, and SpamAssassin
legitimate mail. The decision threshold (0.565) is chosen for ≤1 % false alarms.

| Test | Result |
|---|---|
| Held-out 20 % (5,573 emails) | precision **0.989**, recall **0.975**, F1 **0.982**, false-alarm rate **0.65 %**, ROC-AUC 0.999 |
| Phishing from 2023–2025, trained only on phishing up to 2022 | **94.5 %** caught, 0.6 % false alarms |
| Real phishing source never seen in training (Nazario) | **63.7 %** caught |
| Legitimate-mail source never seen in training (SpamAssassin) | 0.98 % false alarms |

The "never seen" rows show why mixing sources matters: a model trained without real phishing misses about a third of it.

**URL model:** character 3–5-grams + logistic regression on 411,048 labelled URLs. The test websites (74,479 URLs)
never appear in training (split by registrable domain). Dataset formatting quirks are normalised away.

| Test (unseen websites) | precision **0.975** | recall **0.843** | F1 **0.904** | false alarms **0.46 %** | ROC-AUC **0.991** |
|---|---|---|---|---|---|

**Extension Random Forest:** UCI *Phishing Websites*. That dataset has 11,055 rows but only **2,317 distinct
feature patterns**, so a random split tests on rows the model has already seen. Here, cross-validation is grouped by
pattern:

| 5-fold grouped cross-validation | accuracy **0.929** | precision **0.924** | recall **0.916** | F1 **0.920** | false alarms **6.0 %** |
|---|---|---|---|---|---|

(Each distinct pattern counted once: accuracy 0.949, F1 0.946.) Phase 2 also fixed a feature-encoding inversion in
the extension: real-world accuracy through the extension's own code went from **0.70 to the model's true level**.

---

## 7. Privacy and security

* **Local-first:** one SQLite database (`flask\instance\sentinelguard.sqlite3`). No external database, no telemetry.
* **Mailbox tokens** are stored in that local database, never in the browser cookie. OAuth client secrets stay in
  `flask\.env` and `client_secret.json`. Mail access is read-only.
* **Single dedicated user** per installation. Passwords are hashed (Werkzeug), with a minimum of 8 characters and a
  5-minute lock-out after 5 failed logins. Login renews the session and blocks off-site redirects.
* **CSRF protection** on every form and dashboard request. HttpOnly + SameSite cookies. CORS limited to the extension
  and the local dashboard.
* **Extension API** uses its own pairing token (only a SHA-256 hash is stored), with validated, size-limited batches.
* Binds to **127.0.0.1** only; debug mode off by default. Uploaded files are processed in memory and never
  saved. Every outbound request has a timeout.

---

## 8. Retraining the models

```powershell
venv\Scripts\python backend\download_datasets.py            # downloads the git-ignored email corpora (~150 MB)
venv\Scripts\python backend\email_model\train_email_model.py # ~2 min -> flask\models\email_model.joblib (+ metrics)
venv\Scripts\python backend\url_model\train_url_model.py     # ~1.5 min -> flask\models\url_model.joblib (+ metrics)
venv\Scripts\python backend\classifier\train_forest.py       # seconds  -> frontend\model\classifier.json (+ metrics)
```

The app and the training scripts share one text and URL normalisation (`flask\email_analysis.py`,
`flask\url_analysis.py`), so training and real use see the same input. Keep scikit-learn at the pinned version, or
retrain after upgrading. To seed the known-bad sender list: `cd flask; ..\venv\Scripts\python seed_metadata.py`.

---

## 9. Project structure

```
SentinelGuard/
├── setup.ps1 / start.ps1          one-command setup and start
├── requirements.txt               pinned Python packages
├── flask/                         the local dashboard (Flask)
│   ├── app.py                     routes: login, mailboxes, logs, scans, extension API
│   ├── storage.py                 SQLite storage
│   ├── email_analysis.py          email text extraction, content model, header checks
│   ├── url_analysis.py            URL model, link extraction, trusted-site list
│   ├── mail_providers/            gmail.py, outlook.py (same interface)
│   ├── models/                    trained models + their metrics
│   ├── templates/, static/        dashboard pages
│   ├── seed_metadata.py           seeds known-bad senders
│   └── setup_env.py, .env.example configuration
├── frontend/                      the browser extension (Manifest V3)
│   ├── js/features.js             page feature extraction (content script)
│   ├── js/background.js           on-device classification, warnings
│   ├── js/traffic.js              paired browsing log
│   └── model/                     bundled Random Forest + test data + metrics
├── backend/                       training code and datasets
│   ├── email_model/, url_model/, classifier/
│   ├── dataset/                   emails.csv, urldata.csv, dataset.arff, spam_assassin.csv
│   └── download_datasets.py
└── docs/
    ├── report/                    SentinelGuard FYP report
    ├── screenshots/               images used in this README
    └── original-plugin/           report and diagrams of the original plugin (reference only)
```

---

## 10. Limitations

* The content model is trained on public corpora: older Enron/SpamAssassin mail and phishing from one collector.
  Modern newsletters from unknown senders may show as **Suspicious**. The sender and link checks reduce this, but do
  not remove it.
* The URL model sees only the address text. Its dataset dates from around 2012–2017 and mixes phishing with malware.
  It may over-react to long tracking links.
* The list of well-known sites is hand-made (`url_analysis.TRUSTED_DOMAINS`). Extend it for your own institutions.
* The extension's features follow the UCI definitions. Some (domain age, page rank) are not computable in the browser
  and are not used.
* Only the newest 20 emails per mailbox are analysed on each refresh.

---

## 11. Credits and licences

* The browser-extension Random Forest approach and original plugin code come from
  [picopalette/phishing-detection-plugin](https://github.com/picopalette/phishing-detection-plugin) (MIT licence;
  see `LICENSE`). That project's report and diagrams are kept in `docs/original-plugin/` for reference.
* **Nazario phishing corpus**, Jose Nazario, [monkey.org/~jose/phishing](https://monkey.org/~jose/phishing/),
  licensed **CC BY 4.0**.
* SpamAssassin public corpus, [spamassassin.apache.org/old/publiccorpus](https://spamassassin.apache.org/old/publiccorpus/).
* Phishing Email Detection dataset (Kaggle), via
  [huggingface.co/datasets/zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset).
* UCI Machine Learning Repository, *Phishing Websites* dataset (Mohammad, Thabtah & McCluskey).
* Enron spam dataset (V. Kaminski mailbox) and the labelled URL dataset in `backend\dataset`, as used by the
  original project.
