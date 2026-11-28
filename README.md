# LogSentinel

A web-based log analysis system for detecting cyber attacks and suspicious
activity in uploaded web-server logs. Sixth-semester BCA project.

> **Status: Stage 3 of 8 complete (engine, web app, dashboard charts).**
> Incidents and false-positive review, reports, alerts and hosting come in later
> stages. Nothing here claims features that do not exist yet.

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
- 54 automated tests (engine and web app)

## Run it on Windows

You need Python 3.9 or newer. No extra packages are required for this stage.

1. Unzip the project and open Command Prompt **inside** the `LogSentinel` folder.
2. Generate the test log:
   `python tools/generate_sample_logs.py`
3. Run the tests:
   `python -m unittest discover -s tests -v`
4. Scan the log:
   `python run_scan.py sample_logs/access.log`
5. See the full explanations and fixes:
   `python run_scan.py sample_logs/access.log --details`

If `python` is not recognised, try `py` instead (for example `py run_scan.py ...`).

## Project layout

```
app/             Flask web app (models, login, upload, admin, templates)
sentinel/        detection engine (parser, rules, scoring, fixes)
tools/           synthetic log generator
tests/           automated tests
sample_logs/     generated test data (simulated, not real)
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
