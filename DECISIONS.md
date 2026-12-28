# Decisions

The main choices in this project, and the reason for each.

## Product

| Decision | Why |
|---|---|
| One box for links and messages | Nobody has to work out which tab they need first |
| No browser history | A result shows what someone was worried about, so everything clears when they leave. History exists only for signed-in users who turn it on |
| Reports are never stored | The user has the PDF, old results go out of date, and a stored list of worrying links would be a risk if it leaked |
| Near-black pages, large type, and colour only for risk | The risk colours stand out, and each one has a word beside it. There is no motion, and contrast meets WCAG AA. Printed pages and the PDF stay white, to save ink |
| "The link, taken apart" reuses what the checks found | It explains the result without adding a second opinion. It has no effect on the score |
| The filters and "What gave them away" appear for a list of links, not as a saved "Recent scans" | Everything clears when someone leaves, so there is nothing saved to show |
| The site is in English only, with no language link | One language keeps the menu simple. A visitor whose browser asks for Hindi gets English too, because there would be no way to switch back. Hindi messages can still be checked, and the API can still answer in Hindi |
| No API link in the menu | Nobody can get a key while sign-in is off, and visitors never need one. The page is still at `/api-docs` |
| No Account link in the menu for visitors | Checking never needs an account. The page still exists at `/account` for sign-in, API keys and the admin area, and the link appears for people who are signed in |
| The server signs each result for one hour | The report can be made without storing anything, and nobody can edit the score and get a real-looking report |
| A shortened link never shows "No strong signs found" | We can't see where it leads, so the honest answer is "Not enough information" |
| Bulk scans cost a fifth towards the minute limit | Otherwise one list would lock out everyone on the same college Wi-Fi |

## Technology

| Decision | Why |
|---|---|
| Google sign-in through Authlib | The site never sees a password. The usual FastAPI login library is in maintenance mode |
| The live site runs the models without scikit-learn | With it, the daily blocklist refresh used about 500 MB of memory. Now it peaks at 284 MB on the development Mac, and the answers match on all 219,811 links and 13,347 emails. It also means no pickle files, which can run code when loaded |
| Vercel for the website | Its free plan has no long wake-up wait, and 2 GB of memory. It runs the site only while someone uses it, so the blocklists are refreshed by a daily job and kept in the database |
| Neon for PostgreSQL | It has a free plan without an end date, and can be created from inside Vercel |
| Limits are counted in the database | They stay correct after a restart, or with two servers |
| The visitor's address comes from `x-vercel-forwarded-for` | Vercel sets this header itself, so a visitor can't fake it to get around the scan limit |
| Native `fetch` and server-made HTML, no JavaScript framework | Less code, and the site still works with JavaScript off |

## Detection

| Decision | Why |
|---|---|
| Weights stay at 0.9, 0.8 and 0.7. The model outputs are stretched to fit the bands | This keeps the formula and the 31 and 61 cut-offs simple to explain. The stretch points were chosen on validation data only |
| Texts under 30 words use word rules only | The email model wrongly flagged about 28% of ordinary text messages |
| Words count in the email model only if both classes use them | Otherwise it learns names and dates from old mailing lists |
| All links in a message are ranked offline, then the 10 riskiest get the full check | Ten harmless links at the top can't hide the real one |
| Both versions of an email are read (plain and HTML) | A harmless plain version could otherwise hide a phishing HTML one |
| Blocklists are downloaded and searched on our server | Nothing about a visitor's link leaves the site |
| Safe Browsing gets 4-byte hash prefixes, not links | Google can't read the link from them |
| Free hosting domains count as separate sites | One bad page on a shared host must not mark everyone else's |
| Input built to be slow is limited | Tests found that a 1 MB message could keep the server busy for over a minute. The slowest one tested now takes about a second |

## Left out

| Item | Why |
|---|---|
| OpenPhish | Its terms allow personal use only |
| Hindi email model | No open set of genuine Hindi phishing emails was found. Hindi uses word rules and is labelled "limited" |
| Following shortened links | It would mean contacting a submitted link |
