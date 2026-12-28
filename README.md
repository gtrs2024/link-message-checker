# Link and message checker

**Live site:** <https://link-message-checker.vercel.app>

Paste a link, an email or a text message and get a phishing risk score from 0 to 100, with the reasons in plain words. No account is needed. The site is in English. It can also read messages written in Hindi, with limited accuracy.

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
| `app/routes/`, `templates/`, `static/`, `i18n/` | The website. The Hindi text is kept for the API, and `SITE_LANGUAGE` in `app/web.py` can switch the site to it |
| `app/anatomy.py` | The words for "The link, taken apart", the list filters and the bars. It re-tells what the checks found and never changes the score |
| `app/report.py` | The PDF and CSV reports |
| `data/` | Brand list, warning phrases, shorteners. All editable. Sources are in `data/SOURCES.md` |
| `ml/` | Download, prepare, train, tune and measure |
| `models/` | The trained models as plain tables, and `metrics.json` with the measured results |
| `extension/` | The Chrome extension |
| `samples/` | Harmless links, messages and files to try, with the result to expect |
| `tests/` | Tests. `tests/safety/` has one or more for each safety rule |

## Settings

Set these as environment variables, or copy `.env.example` to `.env`. All are optional on your own computer.

| Name | What it does |
|---|---|
| `ENVIRONMENT` | `production` on the live site. Turns on secure cookies and stricter checks |
| `SECRET_KEY` | Signs cookies and reports. 32 or more random characters. The live site won't start without it |
| `DATABASE_URL` | PostgreSQL address. Empty means a local SQLite file |
| `PUBLIC_URL` | The site's address, for example `https://my-checker.vercel.app`. Vercel fills it in |
| `CONTACT` | Contact address shown on the Privacy page |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Turn on sign-in |
| `ADMIN_EMAILS` | Who may open `/admin` |
| `SAFE_BROWSING_KEY` | Turns on Google Safe Browsing |
| `PHISHTANK_ENABLED`, `RDAP_ENABLED` | `false` switches that lookup off |
| `CLIENT_IP_HEADER` | The header where the host puts the visitor's address. Vercel's is filled in |
| `CRON_SECRET` | Lets Vercel start the daily job. 16 or more random characters. Needed on Vercel only |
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
| Blocklists | Refreshed once a day, by a scheduled job on Vercel or by the running site elsewhere. By hand: `python -m app.lookups.blocklists`. A list older than 14 days counts as "couldn't check" |
| Brands | Edit `data/brands.yaml`. Put a domain under `official` only after opening it from an official source |
| Warning phrases | Edit `data/phrases.yaml`, then run `ml.tune`, `ml.evaluate` and the tests |
| Domain registries | `python -m ml.download --again rdap` rewrites `data/rdap_servers.json` |
| Models | Retrain as above, about every 3 to 6 months, or when wrong-result reports show a pattern |

Wrong-result reports never change the model by themselves, because anyone can send a false one.

## Put it online

The site runs on the free plans of [Vercel](https://vercel.com) (the website) and [Neon](https://neon.com) (the PostgreSQL database). `vercel.json` holds the settings.

1. Make the two secrets. This prints both lines, ready to paste:
   ```bash
   python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('CRON_SECRET=' + secrets.token_urlsafe(24))"
   ```
2. On Vercel, choose **Add New > Project** and import this repository. Under **Environment Variables**, paste the two lines and add `CONTACT`. Then press **Deploy**. This first build stops with "Set DATABASE_URL", because there is no database yet.
3. On Neon, create a project in Singapore on the free plan. Press **Connect** and copy the connection string, with connection pooling on. In the Vercel project, add it as `DATABASE_URL` under **Settings > Environment Variables**.
4. Open **Deployments** and redeploy the last one.
5. Open the site, check a link and a message, and download a report.

Every push to `main` then updates the live site. Vercel runs the site only while someone uses it, so a daily job at `/tasks/daily` refreshes the blocklists and deletes what has expired.

**Switched off until they have a key**

| Feature | How to turn it on |
|---|---|
| Sign-in, history, API keys, admin | Create a "Web application" OAuth client in the Google Cloud console, with the redirect address `https://YOUR-SITE/sign-in/done`. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` and `ADMIN_EMAILS` |
| Google Safe Browsing | Enable the Safe Browsing API, create a key limited to it, and set `SAFE_BROWSING_KEY`. It is free for non-commercial use only |
| Gmail | Public access needs Google's review and a yearly security assessment. Pasting the email does the same job |

These three were tested only with stand-ins, not with the real services.

After turning on sign-in, open `/admin` and compare "Your address as this site sees it" with a "what is my IP" page. If they differ, all visitors share one scan limit, and `CLIENT_IP_HEADER` needs changing.

## Known limits

- From the address alone, it misses about a third of recent phishing links (34% of 2,948). Blocklists and domain age help in real checks, but how much hasn't been measured.
- It misses some names that copy a brand and add another word, such as `paytrn-refund` for Paytm.
- It never sees the page itself, or where a shortened link leads.
- Hindi email accuracy isn't measured, because no genuine data was found. On 22 Hindi scam text messages, the word rules caught none. In Indian English, they caught 10 of 24.
- The email examples are old. Mail from a kind of sender the model hasn't seen may be flagged by mistake more often (8.0% in testing, against 1.3% normally).
- It knows 78 brands. 14 of them have no confirmed main domain yet: see `data/brands.yaml`.
- The free plans have limits. If Vercel's or Neon's monthly allowance runs out, the site can stop until the next period.
- PhishTank allows only a few downloads a day without a key. When its list is missing, results say that it couldn't be checked.

## Chrome extension

Open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked** and pick the `extension` folder. Right-click any link and choose **Check this link**. It opens the live site. To use your own copy instead, change the address in `extension/config.js`.
