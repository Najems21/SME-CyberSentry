# 🛡️ SME-CyberSentry: Web-Based System for Localized Phishing Threats in Malaysian SMEs

**Final Year Project (CSP600 / CSP650)**  
**Institution:** Universiti Teknologi MARA (UiTM) – Faculty of Computer and Mathematical Sciences  
**Author:** Ammar Najmuddin Bin Ahmad Khairo  
**Supervisor:** Dr. Waheed Yasin Mohammed Abdul-Wahid  

---

## 📌 Project Overview

**SME-CyberSentry** is an intelligent, lightweight web browser extension designed to provide real-time, localized phishing protection for Small and Medium Enterprises (SMEs) in Malaysia. 

Conventional anti-phishing solutions rely heavily on static blacklists (which fail against zero-day attacks), suffer from English-centric dataset bias, or require resource-heavy cloud API queries that cause browsing lag. Adhering to the **Least Cybersecurity Control Implementation (LCCI)** framework, SME-CyberSentry operates entirely locally on the client's machine to safeguard user privacy and keep browsing fast: a scan takes about 35 ms locally. The first visit to a site adds one HTTPS certificate check, which is then cached for an hour.

### ✨ Key Features
* **Hybrid ML & NLP Detection Engine:** Combines structural URL lexical analysis with semantic Natural Language Processing (NLP) using an ensemble of **Random Forest** and **XGBoost** classifiers.
* **Localized Bahasa Malaysia & Manglish Threat Dictionary:** Detects intent-based social engineering attacks crafted in local Malaysian dialects (e.g., *"Akaun anda disekat"*, *"Sila kemaskini segera"*, *"Pls update ur bank info"*, *"U got parcel stuck dekat warehouse"*).
* **Real-Time Dynamic Risk Scoring:** Evaluates webpages on the fly and displays intuitive color-coded visual warnings (**Safe**, **Medium Risk**, **High Risk**) alongside feature breakdowns and keyword risk weights.
* **Forensic Scan Logs Portal:** Stores historical scan records and extracted ML features in a local SQLite database for post-incident review.
* **Trusted Domain Allowlist & Custom Thresholds:** Allows SME users to whitelist internal company portals to bypass scanning and conserve CPU cycles, as well as customize the ML risk threshold percentage.

---

## 🏗️ System Architecture & Project Structure

```text
SME-CyberSentry/
├── backend/
│   ├── dataset/
│   │   ├── emails_cleaned.csv         # Cleaned Malay phishing email dataset
│   │   ├── train_data.csv             # 80% training split
│   │   ├── test_data.csv              # 20% testing split
│   │   ├── url_dataset_public.csv     # ~69k labelled URLs from public feeds + Tranco
│   │   ├── url_dataset_synthetic.csv  # 6k Malaysian-brand synthetic URLs
│   │   └── SENTENCE_LIST.md           # Phishing / legitimate sentence templates
│   ├── models/
│   │   ├── rf_model.pkl               # Random Forest (URL model)
│   │   ├── xgb_model.pkl              # XGBoost (URL model)
│   │   ├── text_model.pkl             # TF-IDF + Logistic Regression (text model)
│   │   ├── tld_risk.json              # TLD risk learned from training data
│   │   └── model_meta.json            # Feature names, classes, threshold info
│   ├── app.py                         # Local Flask API: /scan, /logs, /allowlist, /settings
│   ├── features.py                    # Shared URL feature extraction (hostname-based)
│   ├── threat_rules.py                # Threat-intel lookup, behaviour checks, TLS verification
│   ├── fetch_threat_intel.py          # Downloads public feeds -> threat_intel.db + public CSV
│   ├── build_url_dataset.py           # Generates the synthetic Malaysian URL supplement
│   ├── train_model.py                 # Trains URL + text models from the database
│   └── test_scan_scenarios.py         # 33 end-to-end safe / medium / high-risk scenarios
├── database/
│   ├── init_db.py                     # Schema + hand-curated Threat Dictionary
│   ├── import_datasets.py             # Loads all CSVs into the DB + mines dictionary phrases
│   ├── cybersentry.db                 # Local SQLite database (generated, not in Git)
│   └── threat_intel.db                # 5.2M-hostname blocklist (generated, not in Git)
├── extension/
│   ├── manifest.json                  # Chrome Extension Manifest V3 (activeTab, scripting, downloads)
│   ├── content.js                     # Page text, URL and behaviour signals (forms, iframes, .exe links)
│   ├── popup.html                     # Extension UI (Scanner, Forensic Logs, Allowlist & Settings)
│   └── popup.js                       # Frontend logic, recent-download check & API calls
├── .gitignore                         # Excludes venv/, caches, generated databases and raw feeds
├── requirements.txt                   # Python package dependencies
└── readme.md                          # Project documentation
```

---

## 🧠 Detection Engine (ML & NLP Pipeline)

The engine runs **two models**, each trained on the signal it can actually learn, and combines them.

### 1. URL model: Random Forest + XGBoost ensemble
19 lexical features taken mainly from the **hostname**, the part of the address an attacker controls (`backend/features.py`). The model classifies a URL as **legit, phishing, gambling or piracy**:

| Feature | What it catches |
| :--- | :--- |
| `Suspicious_TLD` | High-risk endings such as `.top`, `.xyz`, `.tk`, `.click` |
| `Brand_Impersonation` | Brand name on a domain the brand doesn't own (`maybank2u-secure-login.com`) |
| `Brand_Lookalike` | Typosquats and homoglyphs (`rnaybank2u.com`, `g00gle.com`) |
| `Brand_In_Path` | `/maybank/login.php` hosted on an unrelated or hacked site |
| `Is_IP_Host`, `Has_At_Symbol`, `Is_Punycode` | Raw-IP hosts, `real.com@evil.top` tricks, homograph domains |
| `Is_URL_Shortener`, `Free_Hosting` | `bit.ly` and similar shorteners, `*.web.app`, `*.weebly.com` and similar free hosts |
| `Phishy_Host_Words`, `Suspicious_Path` | `login`, `verify`, `semakan`, `kemaskini`… in the hostname, or `.php` login kits in the path |
| `Gambling_Host_Words`, `Streaming_Host_Words` | `slot`, `casino`, `bet`, `4d`… or `nonton`, `live`, `stream`, `movie`… in the hostname |
| `TLD_Risk` | How often each domain ending appeared on malicious sites in the training data (smoothed) |
| `Hostname_Length`, `Num_Subdomains`, `Hostname_Hyphens`, `Hostname_Digits`, `Host_Entropy` | Structure of the hostname |

> **Why `Uses_HTTP` is not a model input:** almost no legitimate training URL uses `http://` (0.3% against 25-29% of malicious ones), so the models learned "HTTP = malicious". HTTP is still shown to the user and password forms on HTTP pages are still reported.

> **Why there is no `URL_Length > 75` rule:** legitimate URLs for Gmail, Google Search, Shopee products, and bank portals are often over 75 characters because of paths and tracking parameters. Total URL length is not a reliable phishing signal, so only the hostname is measured.

### 2. Text model: TF-IDF + Logistic Regression and the Threat Dictionary
* The page text is split into sentences. Each sentence that uses enough known Malay vocabulary is scored by the text model.
* Phrases in `THREAT_DICTIONARY` (Bahasa Malaysia, Manglish, English) are combined with a noisy-OR rule, so several phrases strengthen each other while a single phrase stays moderate.

### 3. Threat intelligence, behaviour & certificate checks (`backend/threat_rules.py`)
| Check | Example it catches |
| :--- | :--- |
| **Offline blocklist lookup**: 5.2M known-bad hostnames from public feeds (`database/threat_intel.db`) | `bintv.cc` (malware feed), known gambling and piracy domains |
| **Drive-by downloads**: the extension reports files the site actually downloaded (`chrome.downloads`) | `jtp-photography.com` silently downloading a `Setup.exe` |
| **Malvertising redirects**: ad-network URL parameters (`zoneid`, `cost`, `clickid`, `subid`…) | Pop-under landing pages |
| **Online gambling**: Malay/English betting terms from `THREAT_DICTIONARY` (category *Gambling*) | `mega888`, `slot online`, `kredit percuma`, `sportsbook` |
| **Illegal streaming**: "free in HD / no sign-up" phrases plus sports or movie context | Free cricket/football streams full of malicious ads |
| **Fake alerts**: tech-support scams and "click Allow" notification tricks | "Your computer is infected, call Microsoft Support" |
| **Credential forms**: a password field on HTTP, or a form that posts to another site | Fake login pages |
| **HTTPS certificate**: a real TLS handshake with chain and hostname verification | Expired, self-signed or wrong-host certificates |

#### How HTTPS is checked
The address bar only shows that a page *claims* `https://`. The engine actually connects to the site and verifies the certificate chain against the Windows trust store plus Mozilla's root bundle (`certifi`). It also checks the hostname, expiry date and issuer. A **valid certificate only means the connection is encrypted, not that the site is honest**: most phishing sites have free valid certificates. So a valid certificate never lowers the risk score; an *invalid* one raises it.

### 4. Fusion
* `Risk = max(URL score, content score, strongest behaviour/blocklist finding)`. Add +10 when at least two engines are ≥ 50%.
* The URL score is **calibrated** for real-world prevalence. A raw model score of 60 maps to 40 (Medium) and 85 maps to 70 (Danger); 1.7% of the unseen legitimate test URLs reach Danger.
* Very popular sites (Tranco top 10k / 100k) have their URL-only score reduced.
* **Official domains** (e.g. `google.com`, `maybank2u.com.my`, `*.gov.my`) never reach *Danger*. If the page *shows* scam content, such as a phishing email open in Gmail, the result is **Medium Risk** with a warning, whatever threshold the user has set.
* The **threat type** shown (Phishing, Online Gambling, Drive-by Download, Illegal Streaming…) comes from concrete evidence first, and from the URL model's guess only when there is none.

### 5. Evaluation
| Test | Result |
| :--- | :--- |
| URL model, held-out domains (malicious vs legit) | Random Forest **77.3%**, XGBoost **84.3%**, ensemble **83.4%** accuracy (4-class ensemble: 82.6%) |
| Text model, unseen email templates | **97.1% accuracy** |
| External Malay scam messages (held-out half, evaluation only) | **56 / 91 flagged**; 2 / 383 ordinary messages and 1 / 34 legitimate websites flagged Medium |
| Scenario suite (`python backend/test_scan_scenarios.py`) | **33/33**: 13 safe, 3 medium, 17 high-risk sites |
| Unseen legit test URLs, URL model only | 1.7% Danger |
| Unseen phishing test URLs, URL model only | 67.2% flagged (Medium or above); content and behaviour checks add more |

---

## 📚 Data Sources (public only)

| Source | Used for | Licence / terms |
| :--- | :--- | :--- |
| [OpenPhish Community Feed](https://openphish.com/) | Live phishing URLs | [Terms](https://openphish.com/terms.html) |
| [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) | Active phishing URLs | See repository |
| [Phishing Army](https://phishing.army/) | Phishing domains | [Licence](https://phishing.army/license/) |
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (Threat Intelligence Feeds, Gambling, Anti-Piracy) | Malware/scam, gambling, piracy domains | GPL-3.0 |
| [The Block List Project](https://github.com/blocklistproject/Lists) | Gambling, piracy, scam, malware domains | Unlicense |
| [Citizen Lab test list (Malaysia)](https://github.com/citizenlab/test-lists/blob/master/lists/my.csv) | Malaysian gambling sites (GMB) | CC BY-NC-SA 4.0 |
| [Tranco list](https://tranco-list.eu/) (incl. subdomains) | Legitimate / popular domains | Free for research (Le Pochat et al., NDSS 2019) |
| [Manglish NLP dataset](https://huggingface.co/datasets/ZafranYusof/manglish-nlp-dataset) | `manglish_public_legit.csv`: ordinary Manglish sentences (legit) | MIT |
| [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) (Almeida & Hidalgo) | `sms_public_ham.csv`: ordinary SMS (legit) | CC BY 4.0 |
| `text_supplement_bm_manglish.csv` | Generated Bahasa Malaysia / Manglish scam and legitimate sentences (`build_text_supplement.py`) | This project |
| `url_dataset_synthetic.csv` | Malaysian-brand phishing patterns and long legitimate URLs (generated) | This project |

The feeds are handled as **text only**; the system never visits the listed sites. `fetch_threat_intel.py` re-downloads the latest versions. URLhaus (abuse.ch) malware URLs can be added with a free Auth-Key.

---

## 🗄️ Database Schema (SQLite)

**`cybersentry.db`**
1. **`THREAT_DICTIONARY`**: 187 Bahasa Malaysia, Manglish and English phrases with language, category, risk weight, source (manual or mined) and support count. Categories are `Urgency`, `Financial`, `Credential`, `Delivery`, `Reward`, `Impersonation`, `Gambling`, `Illegal Streaming`, `Drive-by Download` and `Fake Alert`.
2. **`FORENSIC_SCAN_LOGS`**: Logs every scanned URL, timestamp, NLP keyword hit count, risk score and final verdict.
3. **`EXTRACTED_ML_FEATURES`**: Stores individual feature values linked via Foreign Key (`Log_ID`) to `FORENSIC_SCAN_LOGS`.
4. **`USER_ALLOWLIST`**: Trusted domain names that bypass scanning to save CPU resources.
5. **`USER_SETTINGS`**: User-configured parameters such as `Risk_Threshold`.
6. **`TRAINING_DATASET`**: Every row of the email CSVs (12,400 rows) and the three text supplements (11,600 rows), with label, source file and split.
7. **`URL_DATASET`**: About 75,000 URLs labelled `legit` or `malicious`, with a category (phishing, malware, scam, gambling or piracy), from public feeds, Tranco and the synthetic supplement.

**`threat_intel.db`** *(separate file, rebuilt by `fetch_threat_intel.py`)*: `THREAT_INTEL_DOMAINS` (5.2M hostnames), `POPULAR_DOMAINS` (Tranco top-100k) and `FEED_SOURCES`.

---

## 🚀 Getting Started (Installation & Setup)

Follow these steps to set up and run the project on a new machine (PC or Laptop):

### 1. Clone the Repository
```bash
git clone https://github.com/Najems21/SME-CyberSentry.git
cd SME-CyberSentry
```

### 2. Create and Activate the Python Virtual Environment
```powershell
# Create virtual environment
python -m venv venv

# Activate on Windows PowerShell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
venv\Scripts\activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Initialize the SQLite Database & Import the Datasets
```bash
python database/init_db.py              # schema + hand-curated Threat Dictionary
python backend/fetch_threat_intel.py    # downloads public feeds -> threat_intel.db (~280 MB) + url_dataset_public.csv
python backend/build_url_dataset.py     # Malaysian synthetic supplement -> url_dataset_synthetic.csv
python database/import_datasets.py      # loads ALL CSVs into the DB + mines dictionary phrases
```

### 5. Train the Models (Optional if `.pkl` files are already present)
```bash
python backend/train_model.py         # trains from the database; prints evaluation report
```

### 6. Start the Local Classification Engine
```bash
python backend/app.py
```
The local engine will start running at `http://127.0.0.1:5000`. Keep this terminal window open while using the browser extension.

### 7. Load the Chrome Browser Extension
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (toggle switch in the top-right corner).
3. Click **Load unpacked** (top-left button) and select the `extension/` folder inside this project.
4. Pin **SME-CyberSentry** to your Chrome toolbar.

---

## 🧪 Testing

### Automated scenario suite
```bash
python backend/test_scan_scenarios.py
```
This runs 33 safe, medium and high-risk scenarios through `/scan`, including Gmail, Maybank2u, LHDN, `jtp-photography.com`, `bintv.cc`, gambling sites, typosquats and fake virus alerts. It uses a temporary copy of the database, so your logs are not touched, and it never connects to a malicious site. Expected result: **33/33 scenarios passed**.

### Manual tests in Chrome (safe to visit)
* **Safe browsing:** Visit `https://www.google.com` or `https://uitm.edu.my` and click **Scan Website** $\rightarrow$ **✅ SAFE**.
* **Certificate checks:** `https://expired.badssl.com/`, `https://self-signed.badssl.com/` and `https://wrong.host.badssl.com/` are public test pages with broken certificates $\rightarrow$ **⚠️ HIGH RISK** (*Invalid certificate*).
* **Scam content on an official site:** Open a Malay scam email in Gmail $\rightarrow$ **⚡ MEDIUM RISK** with the matched Bahasa Malaysia / Manglish phrases listed.
* **Allowlist bypass:** Click **+ Allowlist** on any domain and scan again $\rightarrow$ skips the engine and returns **✅ SAFE (0%)**.