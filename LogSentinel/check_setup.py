"""Check that this computer has everything LogSentinel needs.

Run it from inside the LogSentinel folder:

    python check_setup.py

It uses only what comes with Python, so it works even before anything else
is installed. It changes nothing on your computer; it only looks and reports.
"""

import importlib
import importlib.metadata as metadata
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MIN_PYTHON = (3, 9)

# (import name, pip name, what it is used for)
PACKAGES = [
    ("flask", "Flask", "web framework"),
    ("flask_sqlalchemy", "Flask-SQLAlchemy", "database layer (SQLite now, PostgreSQL online)"),
    ("flask_login", "Flask-Login", "user login sessions"),
    ("flask_wtf", "Flask-WTF", "form security (CSRF protection)"),
    ("reportlab", "reportlab", "PDF reports"),
    ("dotenv", "python-dotenv", "keeps passwords and keys out of the code"),
]

# Files that must exist (Stage 1 engine, Stage 2 web app, Stage 3 dashboard, Stage 4 review and rules, Stage 5 reports)
PROJECT_FILES = [
    "sentinel/__init__.py",
    "sentinel/parser.py",
    "sentinel/detector.py",
    "sentinel/remediation.py",
    "tools/__init__.py",
    "tools/generate_sample_logs.py",
    "tests/test_engine.py",
    "run_scan.py",
    "requirements.txt",
    "run.py",
    "app/__init__.py",
    "app/models.py",
    "app/auth.py",
    "app/main.py",
    "app/admin.py",
    "app/templates/base.html",
    "app/static/style.css",
    "app/static/dashboard.js",
    "app/static/vendor/chart.umd.js",
    "app/templates/dashboard.html",
    "app/incidents.py",
    "app/review.py",
    "app/rules.py",
    "app/migrate.py",
    "app/static/theme.js",
    "app/templates/incidents.html",
    "app/templates/rules.html",
    "app/templates/lists.html",
    "tests/test_stage4.py",
    "app/investigate.py",
    "app/reports.py",
    "app/templates/ip_profile.html",
    "app/templates/explorer.html",
    "tests/test_stage5.py",
    "app/settings.py",
    "app/templates/settings.html",
    "app/static/nav.js",
    "app/static/settings.js",
    "tests/test_settings.py",
    "tests/test_app.py",
    "app/permissions.py",
    "app/alerts.py",
    "app/ratelimit.py",
    "app/static/confirm.js",
    "tests/test_ratelimit.py",
    "app/mailer.py",
    "app/templates/alerts.html",
    "tests/test_alerts.py",
    "tests/test_roles.py",
]

problems = []      # things that must be fixed
warnings = []      # things that are worth knowing


def ok(text):
    print(f"  [OK]       {text}")


def bad(text, fix=None):
    print(f"  [MISSING]  {text}")
    if fix:
        print(f"             -> {fix}")
    problems.append(text)


def warn(text, fix=None):
    print(f"  [NOTE]     {text}")
    if fix:
        print(f"             -> {fix}")
    warnings.append(text)


def run(cmd, cwd=None, timeout=120):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd,
                              timeout=timeout)
        return done.returncode, (done.stdout + done.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def section(title):
    print(f"\n{title}")
    print("-" * len(title))


# ---------------------------------------------------------------------------
print("=" * 60)
print("LOGSENTINEL SETUP CHECK")
print("=" * 60)

# 1. Python ------------------------------------------------------------------
section("1. Python")
version = sys.version_info
text = f"Python {version.major}.{version.minor}.{version.micro}"
if (version.major, version.minor) >= MIN_PYTHON:
    ok(f"{text} (need {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer)")
else:
    bad(f"{text} is too old (need {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer)",
        "Install the latest Python from https://www.python.org/downloads/ "
        "and tick 'Add python.exe to PATH' on the first installer screen.")
print(f"             running from: {sys.executable}")

in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
if in_venv:
    ok("a virtual environment is active (good: packages stay inside the project)")
else:
    warn("no virtual environment is active",
         "Recommended. Create one with:  python -m venv venv   then activate it "
         "with:  venv\\Scripts\\activate")

# 2. pip ---------------------------------------------------------------------
section("2. pip (the installer for Python packages)")
code, out = run([sys.executable, "-m", "pip", "--version"])
if code == 0:
    ok(out.split(" from ")[0])
else:
    bad("pip is not available",
        "Run:  python -m ensurepip --upgrade")

# 3. Built-in database -------------------------------------------------------
section("3. Database (SQLite comes with Python)")
try:
    import sqlite3
    ok(f"SQLite {sqlite3.sqlite_version}")
except ImportError:
    bad("the sqlite3 module is missing",
        "Reinstall Python from python.org (the standard installer includes it).")

# 4. Python packages ---------------------------------------------------------
section("4. Python packages")
missing_packages = []
for import_name, pip_name, purpose in PACKAGES:
    try:
        importlib.import_module(import_name)
        try:
            ver = metadata.version(pip_name)
        except metadata.PackageNotFoundError:
            ver = "installed"
        ok(f"{pip_name} {ver}  ({purpose})")
    except ImportError:
        missing_packages.append(pip_name)
        bad(f"{pip_name} is not installed  ({purpose})")

if missing_packages:
    print("\n             To install everything at once, run:")
    print("             python -m pip install -r requirements.txt")

# 5. Git ---------------------------------------------------------------------
section("5. Git (needed to upload the project to GitHub)")
git = shutil.which("git")
if git:
    code, out = run(["git", "--version"])
    ok(out)
    for key, label in (("user.name", "your name"), ("user.email", "your email")):
        code, val = run(["git", "config", "--global", key])
        if code == 0 and val:
            ok(f"Git knows {label}: {val}")
        else:
            warn(f"Git does not know {label} yet",
                 f'Run:  git config --global {key} "YOUR VALUE HERE"')
else:
    bad("Git is not installed or not on PATH",
        "Install it from https://git-scm.com/download/win (keep the default "
        "options), then close and reopen Command Prompt.")

# 6. Project files -----------------------------------------------------------
section("6. Project files (Stages 1 to 5)")
missing_files = [f for f in PROJECT_FILES if not os.path.exists(os.path.join(HERE, f))]
if not missing_files:
    ok(f"all {len(PROJECT_FILES)} expected files are present")
else:
    for f in missing_files:
        bad(f"file not found: {f}",
            "Unzip the latest LogSentinel zip again and run this script from inside "
            "the LogSentinel folder.")

# 7. Stage 1 tests -----------------------------------------------------------
section("7. Automated tests (engine and web app)")
if missing_files:
    warn("skipped, because some project files are missing")
else:
    code, out = run([sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                    cwd=HERE, timeout=300)
    lines = [ln for ln in out.splitlines() if ln.strip()]
    ran = next((ln for ln in lines if ln.startswith("Ran ")), "")
    if code == 0:
        ok(f"{ran}; result: OK")
    else:
        bad(f"tests did not pass ({ran or 'could not run'})",
            "Copy the lines printed below and send them to Claude.")
        print()
        for ln in lines[-25:]:
            print("             " + ln)

# Summary --------------------------------------------------------------------
print("\n" + "=" * 60)
if problems:
    print(f"RESULT: {len(problems)} thing(s) need fixing before we build:")
    for p in problems:
        print(f"  - {p}")
    print("\nFix them using the lines marked '->' above, then run this script")
    print("again. When it says READY, send the whole output to Claude.")
    print("=" * 60)
    sys.exit(1)

print("RESULT: READY. Everything needed for the next stage is installed.")
if warnings:
    print(f"({len(warnings)} optional note(s) above are worth a look.)")
print("=" * 60)
sys.exit(0)
