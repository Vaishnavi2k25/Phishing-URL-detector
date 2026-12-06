# CyberShield: Phishing URL Detector

A full-stack web app that scores a web address for phishing warning signs and explains why.

## Tech stack
| Layer | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask (REST API) |
| Database | SQLite |
| Machine learning | scikit-learn Random Forest |

## Run it
Needs Python 3.9 or newer.

    cd phishing-url-detector
    python -m venv .venv
    # Windows:      .venv\Scripts\activate
    # macOS/Linux:  source .venv/bin/activate
    pip install -r requirements.txt
    python train.py --demo
    python app.py

Open http://127.0.0.1:5000. On some systems the command is `python3`.

## Train on real data
Dataset: PhiUSIIL Phishing URL (UCI, 235,795 URLs, CC BY 4.0; credit it in your report)
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

Download it, copy `PhiUSIIL_Phishing_URL_Dataset.csv` into this folder, then:

    python train.py PhiUSIIL_Phishing_URL_Dataset.csv

Restart `python app.py` afterwards. In this dataset 0 means phishing and 1 means genuine,
which is the default here. For other files use `--url-column`, `--label-column`, `--phishing-label`.

## Machine learning
- Model: Random Forest with 16 features taken from the URL text (`ml_model.py`).
- Testing: 80/20 split grouped by domain, with precision, recall, F1 and a confusion matrix.
- The rules give the verdict; the model score is shown as a second opinion.
- A high test score may not carry over to real life. Datasets can have shortcuts (for example,
  genuine URLs that are mostly home pages), so also try your own links with long paths.
- Only load model files that you trained yourself.

## Run the tests
    python -m unittest discover tests

## Project structure
    app.py                Flask routes, rate limit, security headers
    detector.py           Detection rules and scoring
    database.py           Scan history (SQLite)
    templates/index.html  Page
    static/style.css      Design
    static/app.js         Calls the API and shows results
    ml_model.py           URL features and prediction
    train.py              Trains and evaluates the model
    static/background.js  Animated 3D globe and grid
    static/theme.js       Applies the saved theme before the page is drawn
    static/charts.js      Dashboard charts
    reports.py            PDF reports
    network_checks.py     DNS, SSL and domain age, with SSRF protection
    tests/test_app.py     Automated tests

## API
| Method | Route | Purpose |
|---|---|---|
| POST | /api/scan | Body `{"url": "..."}`; returns score, verdict, findings |
| GET | /api/history | Recent scans (`?limit=`, default 10, max 100) |
| DELETE | /api/history | Delete history |
| GET | /api/stats | Counts per verdict |

## Dashboard features
Analytics charts, risk filters, URL search, per-record PDF and delete, CSV export,
batch scan (up to 100 URLs) and an optional DNS, SSL and domain age check.

| Method | Route | Purpose |
|---|---|---|
| POST | /api/batch | Body `{"csv": "..."}` |
| POST | /api/check | Body `{"url": "..."}`; DNS, SSL, domain age |
| DELETE | /api/history/<id> | Delete one record |
| GET | /api/analytics?days=7 or 30 | Chart data |
| GET | /api/report/<id>.pdf | PDF report |
| GET | /api/export.csv | History as CSV |

## How detection works
Each rule that matches adds points (maximum 100).
0-24 Low, 25-49 Medium, 50-74 High, 75-100 Critical.
Rules cover HTTPS, '@' tricks, IP hosts, look-alike and impersonated brands,
international characters, risky domain endings, shorteners, subdomains, hyphens,
random names, ports, keywords, length, encoding, embedded links and program downloads.

## Security choices
- Submitted web pages are never opened. The optional network check blocks private and local addresses.
- Results are inserted with `textContent`, which prevents script injection.
- SQL queries use parameters.
- Passwords, query strings and fragments are removed before saving. Paths are kept.
- Content Security Policy, request size limit and a basic rate limit.

## Limitations
- Rule weights were chosen by hand and not measured on a real dataset.
- The demo model learns made-up patterns. Train on real data before reporting accuracy.
- It does not check blocklists or page content. Threat intelligence APIs are not integrated.
- The brand list is small. Real country sites missing from it may be flagged.
- History is shared by everyone using the same server and there is no login.
  Add accounts and a production server (such as Gunicorn or Waitress) before publishing it online.

## Future ideas
Compare other models, add a threat-intelligence API, user accounts, a browser extension.
