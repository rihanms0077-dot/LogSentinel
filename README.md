# LogSentinel

A web-based log analysis system for detecting cyber attacks and suspicious
activity in uploaded web-server logs. Sixth-semester BCA project.

> **Status: Stage 4 of 8 complete (engine, web app, dashboard, incidents and review).**
> PDF/CSV reports, email alerts and hosting come in later stages. Nothing
> here claims features that do not exist yet.

## Web app (Stage 2)

- Register / sign in / sign out. Passwords are hashed. An account locks for
  5 minutes after 5 wrong passwords. All forms have CSRF protection.
- Roles: the first user is the **admin**; everyone after is an **analyst**.
  Analysts see only their own uploads; admins manage users.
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
- Dark / Light mode button that remembers your choice.
- Log content is always HTML-escaped, so an attack string in a log cannot run
  in your browser.

Run it:

```
pip install -r requirements.txt
python run.py
```
then open http://127.0.0.1:5000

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
- 80 automated tests (engine and web app)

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
   and register. The first account becomes the administrator.
5. Upload `sample_logs/access.log` or any file from `datasets/`.

Command-line scan (no web app needed):
`python run_scan.py sample_logs/access.log --details`

Run the tests only: `python -m unittest discover -s tests -v`

If `python` is not recognised, try `py` instead.

## Project layout

```
app/             Flask web app (models, login, upload, admin, templates)
sentinel/        detection engine (parser, rules, scoring, fixes)
tools/           synthetic log generator
tests/           automated tests
sample_logs/     generated test data (simulated, not real)
datasets/        more synthetic practice logs with answer keys
run.py           starts the web app
run_scan.py      command-line scan
```

## Limits (stated honestly)

- Logs show requests only. Attacks hidden in POST bodies cannot be seen.
- Rules catch known patterns. A disguised attack may be missed, and normal
  traffic can occasionally look suspicious.
- An IP address identifies a network source, not a person. A risk score is a
  prioritisation aid, not proof of guilt.
- The tool analyses and reports. It does not block anything or change a firewall.
- All test data is synthetic. IP addresses come from ranges reserved for
  documentation and testing. Never test against websites you do not own.
