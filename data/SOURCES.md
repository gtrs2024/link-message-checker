# Where the data came from

Everything was downloaded on 28 December 2026. Exact addresses, sizes and SHA-256 fingerprints are written to `data/raw/*.source.json` when `ml/download.py` runs. Raw data is not in git. Links inside these sets are handled as text and were never opened.

| Source | Used for | Licence or terms | Notes |
|---|---|---|---|
| [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI) | Links: training and testing | CC BY 4.0 | Every genuine link in it is a bare homepage. See "Shortcuts" below |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Links: training and testing. Live blocklist | MIT | Changes daily |
| [PhishTank](https://phishtank.org/developer_info.php) | Recent phishing links: testing only. Live blocklist | Free to use, with credit | New sign-ups are closed. Downloads without a key are limited to a few a day |
| [Common Crawl](https://commoncrawl.org/terms-of-use) index | Genuine links with paths, and genuine login pages | Common Crawl terms of use | Only its index (lists of addresses) was read, not the pages |
| [Tranco](https://tranco-list.eu/) | `data/popular.txt`: widely visited domains | Free to use. Built from several lists with their own licences, including CC BY-SA 4.0 | |
| [Curated phishing emails](https://zenodo.org/records/8339691) (Zenodo 8339691) | Emails: Nazario (phishing), Enron and SpamAssassin (normal) | CC BY 4.0 for the collection. Writers of the emails may keep their own rights | The original Nazario and Enron pages did not respond, so this copy was used |
| [ScamShield test messages](https://zenodo.org/records/20480151) (Zenodo 20480151) | Text messages in Hindi and Indian English: testing only | CC BY 4.0 for the rows used | Template-made, and much of the Hindi looks machine-translated |
| [IANA RDAP list](https://data.iana.org/rdap/dns.json) | `data/rdap_servers.json`: which registry to ask about a domain | Public registry data | |
| IBM Plex fonts | The website and PDF reports | SIL Open Font License, in `app/static/fonts/OFL.txt` | |

OpenPhish is **not** used: its terms allow personal use only and forbid showing the results to others.

Made for this project: `brands.yaml`, `phrases.yaml` and `shorteners.txt`. In `brands.yaml`, each domain under `official` was opened and confirmed on 28 December 2026. Those under `known` were not.

## How the data was split

Links are split by registered domain, so the same site is never in both training and testing. Emails that are nearly the same always go into the same part.

| Links | Training | Validation |
|---|---|---|
| Genuine, PhiUSIIL (homepages) | 43,048 | 8,967 |
| Genuine, Common Crawl (pages) | 26,177 | 5,367 |
| Phishing, PhiUSIIL | 53,949 | 11,783 |
| Phishing, Phishing.Database | 28,021 | 6,168 |

| Emails | Training | Validation | Test |
|---|---|---|---|
| Normal, Enron | 5,607 | 1,140 | 1,188 |
| Normal, SpamAssassin | 2,856 | 564 | 566 |
| Phishing, Nazario | 1,009 | 191 | 226 |

The link test set has 17,664 phishing and 14,925 genuine links. Separate from it are 405 genuine login pages and 2,948 recent PhishTank links. One domain appears both in the login pages used for validation and in the recent phishing set. No other domain is shared.

## Shortcuts we found and removed

- **"A path means phishing."** In PhiUSIIL, genuine links have no path. Genuine links with paths were added from Common Crawl, in the same proportion as for phishing.
- **Names and dates in old emails.** Words such as "Enron", people's names, months and years are removed, and a word counts only if both phishing and normal emails use it.
- **Missing links.** The phishing emails had their links stripped out, so "has a link" would have meant "normal". Links are removed from the text in both.

## Shortcuts that remain

- The normal emails are from about 2000 to 2008 and the phishing mostly from 2015 to 2022. When Enron was left out of training, 8.0% of its test emails were flagged, against 1.3% normally. Mail from a kind of sender the model has never seen may do as badly.
- Common Crawl pages are assumed to be genuine. A few may not be.
