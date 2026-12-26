# PhishGuard: Email Spam and Phishing Detection System

## Run
    pip install -r requirements.txt
    python train.py
    python app.py
Open http://127.0.0.1:5000

Inbox scan: turn on 2-Step Verification in your Google account, create an App password, and use it here (not your normal password). Delete moves mail to Trash. Run locally only.

## How to use the inbox scanner
1. Turn on 2-Step Verification in your Google Account.
2. Go to https://myaccount.google.com/apppasswords and create an app password.
3. Run `python app.py` and open http://127.0.0.1:5000
4. Email: enter your full Gmail address.
5. App password: enter the 16-character app password, not your normal Gmail password.
6. IMAP Server: imap.gmail.com
7. Click "Check Inbox for Spam".

## Architecture
Email (pasted or .eml) -> Flask -> (1) TF-IDF + Logistic Regression spam score
(2) rule-based phishing checks on text, sender and links -> verdict -> SQLite history

## Files
app.py (web routes), detector.py (phishing rules), train.py (model), templates/ (UI), data/ (samples)

## Limitations
- The 24 sample emails are only for demonstration. Train on a large public dataset
  (SpamAssassin, Enron-Spam) before reporting accuracy: `python train.py big.csv`
- SPF/DKIM headers, attachments and hidden HTML link targets are not inspected.
- A clean result does not prove an email is safe.

## Test input
Subject: Urgent: account suspended
Body: Dear customer, verify your password at http://paypa1-secure-login.com/verify

## Future scope
Gmail integration, header authentication checks, URL reputation lookup, user login.
