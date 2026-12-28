# Link and message checker

Paste a link, an email or a text message and get a phishing risk score from 0 to 100, with the reasons in plain words. No account is needed. It works in English and Hindi.

It reads links as text and **never opens them**. It can miss things, so it never calls anything "safe".

## Run it on your computer

You need Python 3.12 or newer.

```bash
python3.12 -m venv .venv
```
```bash
.venv/bin/pip install -r requirements-dev.txt
```
```bash
.venv/bin/python -m app.lookups.blocklists
```
```bash
.venv/bin/python -m uvicorn app.main:app --reload
```

Then open <http://localhost:8000>. The third command downloads the blocklists (about 17 MB). On Windows, use `.venv\Scripts\` in place of `.venv/bin/`.

The trained models are already in `models/`, so you don't need to train anything first.

## How it works

1. `app/checks/urltools.py` splits the link into parts and finds the real registered domain. Nothing is contacted.
2. **Address check** (`url_check.py`): a random forest scores 27 features of the address, and readable rules explain it.
3. **Domain check** (`domain_check.py`, `brands.py`): the domain's age, brand imitation and blocklists.
4. **Message check** (`email_check.py`): warning words, sender headers, mismatched links, attachments, and a word model for English emails.
5. `app/risk.py` combines them: `risk = 100 × (1 − (1 − 0.9 × address) × (1 − 0.8 × domain) × (1 − 0.7 × message))`. Each check can only raise the score.
6. `app/scan.py` runs all of this and returns codes. `app/i18n/en.yaml` and `hi.yaml` turn the codes into sentences for the site, the PDF and the API.

| Folder | What is in it |
|---|---|
| `app/checks/` | The checks. None of them uses the internet |
| `app/lookups/` | The only code that contacts other services during a check, from a fixed list in `http.py` |
| `app/routes/`, `templates/`, `static/`, `i18n/` | The website, in both languages |
| `app/report.py` | The PDF and CSV reports |
| `data/` | Brand list, warning phrases, shorteners. All editable. Sources are in `data/SOURCES.md` |
| `ml/` | Download, prepare, train, tune and measure |
| `models/` | The trained models as plain tables, and `metrics.json` with the measured results |
| `extension/` | The Chrome extension |
| `tests/` | Tests. `tests/safety/` has one or more for each safety rule |

## Settings

Set these as environment variables, or copy `.env.example` to `.env`. All are optional on your own computer.

| Name | What it does |
|---|---|
| `ENVIRONMENT` | `production` on the live site. Turns on secure cookies and stricter checks |
| `SECRET_KEY` | Signs cookies and reports. 32 or more random characters. The live site won't start without it |
| `DATABASE_URL` | PostgreSQL address. Empty means a local SQLite file |
| `PUBLIC_URL` | The site's address, for example `https://my-checker.onrender.com` |
| `CONTACT` | Contact address shown on the Privacy page |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Turn on sign-in |
| `ADMIN_EMAILS` | Who may open `/admin` |
| `SAFE_BROWSING_KEY` | Turns on Google Safe Browsing |
| `PHISHTANK_ENABLED`, `RDAP_ENABLED` | `false` switches that lookup off |
| `CLIENT_IP_HEADER` | The header where the host puts the visitor's address. `cf-connecting-ip` on Render |
| `GMAIL_ENABLED` | Leave `false` until Google approves the app |
| `SCANS_PER_MINUTE`, `SCANS_PER_DAY` | Limits for each connection (30 and 1000) |
| `API_PER_MINUTE`, `API_PER_DAY` | Limits for each API user (30 and 500) |

The rest are in `app/config.py`, with comments.

## Tests

```bash
.venv/bin/python -m pytest
```

The tests run with the network cut off, so they also prove that a submitted link is never contacted. To run them on PostgreSQL, set `TEST_DATABASE_URL` to an **empty test database**: the tests delete its contents.

`tools/load_test.py` measures speed and memory. How to use it is at the top of the file.

## Train and measure the models

You only need this to change or update the models. It downloads about 120 MB, and links in the data are never opened. For fresh data, use `ml.download --again` in the first command.

```bash
.venv/bin/python -m ml.download && .venv/bin/python -m ml.commoncrawl && .venv/bin/python -m ml.loginpages && .venv/bin/python -m ml.hindi_sms
```
```bash
.venv/bin/python -m ml.prepare_urls && .venv/bin/python -m ml.prepare_emails
```
```bash
.venv/bin/python -m ml.train && .venv/bin/python -m ml.tune && .venv/bin/python -m ml.evaluate
```

- `train` fits both models and saves them in `models/`.
- `tune` sets the cut-offs using validation data only.
- `evaluate` measures them on test data and writes `models/metrics.json`. The About page shows those figures and no others.

Always run all three together. Then compare the new `metrics.json` with the old one (`git diff models/metrics.json`), run the tests, and deploy only if genuine login pages are still flagged less than 2% of the time.

## Keep it up to date

| What | How |
|---|---|
| Blocklists | The running site refreshes them once a day. By hand: `python -m app.lookups.blocklists`. A list older than 14 days counts as "couldn't check" |
| Brands | Edit `data/brands.yaml`. Put a domain under `official` only after opening it from an official source |
| Warning phrases | Edit `data/phrases.yaml`, then run `ml.tune`, `ml.evaluate` and the tests |
| Domain registries | `python -m ml.download --again rdap` rewrites `data/rdap_servers.json` |
| Models | Retrain as above, about every 3 to 6 months, or when wrong-result reports show a pattern |

Wrong-result reports never change the model by themselves, because anyone can send a false one.

## Put it online

Read `LAUNCH.md` first: it lists what must be settled before real people use the site. In short:

1. Create a free PostgreSQL database at Neon, and copy its connection string.
2. Put this project in a GitHub repository.
3. On Render, choose **New > Blueprint**, pick the repository, and fill in the values it asks for. `render.yaml` holds the rest.
4. Open the site, sign in, go to `/admin`, and follow the checks in `LAUNCH.md`.

## Chrome extension

Open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked** and pick the `extension` folder. Right-click any link and choose **Check this link**. It uses the address in `extension/config.js`, which you change to your live site.
