# Samples for trying the site

Everything here is harmless. The scam addresses end in `.example`, or use a number reserved for examples, so no real site is behind them.
The scores were recorded on 28 December 2026 with model 2026.12.28. They can change if the model or the rules change.

## Paste into "Link or message"

| Paste this | Expected result |
|---|---|
| `https://sbi.kyc-update.example/verify/otp` | 77, High risk |
| `http://203.0.113.7/secure/login` | 90, High risk |
| `https://parcel-redelivery-fee.example/pay` | 45, Suspicious |
| `https://bit.ly/3xK29ab` | Not enough information, because a short link hides where it goes |
| `https://www.wikipedia.org/` | 4, No strong signs found |
| `https://sbi.bank.in/` | 3, No strong signs found (State Bank of India's official site) |
| `Dear customer, your account will be blocked today. Complete your KYC at https://mybannk-login.example/kyc and share the OTP to avoid a penalty.` | 64, High risk |
| `Hi, class is moved to 11 am tomorrow in room 204. Bring your lab record, see you there.` | 0, No strong signs found |
| `प्रिय ग्राहक, आपका खाता आज बंद हो जाएगा। तुरंत अपना ओटीपी साझा करें।` | 55, Suspicious, with a note that Hindi checking is limited |
| `ftp://files.example/x` | An error message, because only http and https links can be checked |

## Files

| Tab | File | Expected result |
|---|---|---|
| Upload a file | `fake-bank-email.eml` | 82, High risk |
| Upload a file | `ordinary-email.eml` | 8, No strong signs found |
| Upload a file | `invoice.pdf.exe` (a plain text file with a risky name) | 68, High risk |
| QR code | `risky-qr-code.png` | 77, High risk |
| Many links | `many-links.csv` | 7 rows: 2 high risk, 1 suspicious, 2 no strong signs, 1 not enough information, 1 that can't be read |

## A known miss

`https://paytrn-refund.example/claim` copies Paytm's name but gets only 29, "No strong signs found". See "Known limits" in the main `README.md`.
