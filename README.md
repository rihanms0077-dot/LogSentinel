# LogSentinel

A web-based log analysis system for detecting cyber attacks and suspicious
activity in uploaded web-server logs. Sixth-semester BCA project.

> **Status: Stage 5 of 8 complete (engine, web app, dashboard, incidents, investigation, reports, settings).**
> Email alerts, settings and hosting come in later stages. Nothing
> here claims features that do not exist yet.

## Web app (Stage 2)

- Register / sign in / sign out. Passwords are hashed. An account locks for
  5 minutes after 5 wrong passwords. All forms have CSRF protection.
- Roles (one shared workspace): the first account is the **admin**. After that
  there is no public sign-up; the admin creates accounts on the Users page (the
  person must change the temporary password at first sign-in). **Admins** upload,
  delete and re-scan logs, manage IP lists, custom rules and accounts. **Analysts**
  can view every log, finding, dashboard and report, and review findings
  (confirm or false positive, with a note), but cannot change anything else.
- Upload an Apache/Nginx access log (.log or .txt, up to 20 MB). A SHA-256
  fingerprint is recorded, the detection engine runs, and the findings are
  saved with evidence, MITRE ATT&CK mapping and recommended fixes.
- **Dashboard** per upload: traffic-over-time, attack types, riskiest IPs,
  status codes and risk levels. Click an attack-type bar to jump to what the
  problem is and how to fix it. Charts use Chart.js (MIT licence), bundled
  locally in `app/static/vendor/`, so no internet is needed.
- **Incidents:** everything one IP did, in time order, as one attack story
  (for example scan, then password guessing, then SQL injection), with a flag
  when a login may have succeeded.
- **False-positive review:** mark each finding as confirmed or false positive
  with a note. Dismissed findings leave the incident score.
- **IP whitelist / blocklist** and **custom rules** built from safe choices
  (field, condition, text, or a count within a time window). No code or regex
  from users is ever run. Press Re-scan to apply them; your reviews are kept.
- **IP investigation:** click any IP for its profile (requests, responses,
  busiest minute, most requested paths, user agents, its incident story).
- **Request explorer:** search and filter the raw log lines by IP, status
  (404 or 4xx), method, or text. Plain text matching, never patterns.
- **Reports:** download a PDF report (summary, charts, incidents, findings with
  fixes) or a CSV of the findings. CSV cells that could run as spreadsheet
  formulas are neutralised, and PDF text is cleaned, because log text is
  written by whoever sent the request.
- **Settings page:** theme (device / light / dark), text size, compact tables,
  how times are shown (as in the log, UTC or India time), rows per page,
  change password and email, delete all your uploads, delete your account.
- **Works on any screen:** phone, tablet, laptop and wide monitors. The menu
  collapses on small screens and wide tables scroll inside their card.
- Log content is always HTML-escaped, so an attack string in a log cannot run
  in your browser.

Run it:

```
pip install -r requirements.txt
python run.py
```
then open http://127.0.0.1:5000

## Screenshots

All screenshots use simulated data (fake attackers from reserved test IP ranges).

| | |
|---|---|
| ![Dashboard](docs/screenshots/05-dashboard.png) | ![Dashboard, dark theme](docs/screenshots/12-dashboard-dark.png) |
| Dashboard with charts and fixes | Same dashboard, dark theme |
| ![Findings](docs/screenshots/03-findings.png) | ![Incidents](docs/screenshots/06-incidents.png) |
| Findings with evidence and review | Incident timeline per attacker |
| ![IP profile](docs/screenshots/07-ip-profile.png) | ![Alerts](docs/screenshots/08-alerts.png) |
| One IP's full profile | Alerts after a scan |
| ![Settings](docs/screenshots/11-settings.png) | ![Mobile](docs/screenshots/13-mobile-findings.png) |
| Settings (theme, alerts, account) | Phone screen |

## What works now

- Parses Apache / Nginx "combined" access logs
- Detects: brute-force logins, SQL injection, directory traversal, XSS,
  scanner tools, sensitive-file probing, bursts of 404 errors
- Blocklist and whitelist of IP addresses
- Custom rules built from safe conditions (field, operator, value, or a
  count-in-time-window threshold). No code or regex is ever executed.
- Risk score and level (Low / Medium / High) per IP, with an explanation
- Each finding includes evidence log lines, a MITRE ATT&CK technique,
  and recommended fixes
- Generator for **synthetic** test logs with an answer key
- Alerts: a bell link in the top bar when a scan finds High (or Medium) risk IPs, with optional email
- Delete scans straight from the Uploads list (with an "are you sure?" prompt)
- "Load demo data" button: scans the built-in simulated log, no file needed
- Rate limiting on login, register, upload, test email and create-account requests (HTTP 429 when exceeded)
- 158 automated tests (engine and web app)

## Run it on Windows

You need Python 3.9 or newer and Git.

1. Download or clone the project and open Command Prompt **inside** the
   `LogSentinel` folder.
2. Create and activate a virtual environment, then install the packages:
   ```
   python -m venv venv
   venv\Scripts\activate
   python -m pip install -r requirements.txt
   ```
3. Check that everything is in place (also runs all the tests):
   `python check_setup.py`
4. Start the web app: `python run.py`, then open http://127.0.0.1:5000
   and register. The first account becomes the administrator; after that, create accounts from the Users page.
5. Upload `sample_logs/access.log` or any file from `datasets/`.

Command-line scan (no web app needed):
`python run_scan.py sample_logs/access.log --details`

Run the tests only: `python -m unittest discover -s tests -v`

If `python` is not recognised, try `py` instead.

## Email alerts (optional)

In-app alerts need no setup. To also send emails (for example through Gmail):

1. In your Google account turn on 2-Step Verification, then create an
   **app password** (Google Account, Security, App passwords). Use that, never
   your real password.
2. In the project folder create a file named `.env` (it is git-ignored, so it is
   never uploaded) containing:
   ```
   MAIL_USERNAME=youraddress@gmail.com
   MAIL_PASSWORD=the-16-letter-app-password
   ```
   Optional: `MAIL_SERVER`, `MAIL_PORT` (default smtp.gmail.com, 587), `MAIL_FROM`,
   and `APP_BASE_URL` (for example `https://your-site.example`) so emails contain a link.
3. Restart `python run.py`. In **Settings, Alerts** tick "Also email me" and use
   "Send me a test email".

Everyone chooses their own alert settings. Emails are sent after a new upload only,
not after a re-scan.

## Project layout

```
app/             Flask web app (models, login, upload, admin, alerts, templates)
sentinel/        detection engine (parser, rules, scoring, fixes)
tools/           synthetic log generator
tests/           automated tests
sample_logs/     generated test data (simulated, not real)
datasets/        more synthetic practice logs with answer keys
run.py           starts the web app
run_scan.py      command-line scan
```

## Settings for hosting (environment variables)

| Name | What it does |
|---|---|
| `SECRET_KEY` | Signs login sessions. Set a long random value on a host. |
| `DATABASE_URL` | PostgreSQL address on a host. Leave empty locally (SQLite is used). |
| `MAIL_USERNAME`, `MAIL_PASSWORD` | Turn on email alerts (see above). |
| `APP_BASE_URL` | Your site's address, used for links inside emails. |
| `TRUST_PROXY=1` | Set on a host behind a proxy so rate limiting sees each visitor's real address. |
| `RATELIMIT_ENABLED=0` | Switches rate limiting off (not recommended online). |
| `REGISTRATION_OPEN=1` | Allows public sign-up. Off by default: the admin creates accounts. |

Rate limits are counted in memory per server process, so run one process (or accept looser limits with several).

## Limits (stated honestly)

- Logs show requests only. Attacks hidden in POST bodies cannot be seen.
- Rules catch known patterns. A disguised attack may be missed, and normal
  traffic can occasionally look suspicious.
- An IP address identifies a network source, not a person. A risk score is a
  prioritisation aid, not proof of guilt.
- The tool analyses and reports. It does not block anything or change a firewall.
- All test data is synthetic. IP addresses come from ranges reserved for
  documentation and testing. Never test against websites you do not own.
