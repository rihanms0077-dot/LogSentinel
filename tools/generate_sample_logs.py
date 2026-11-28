"""Generate SYNTHETIC web-server logs for testing LogSentinel.

Everything here is simulated. IP addresses come from ranges reserved for
documentation and testing (RFC 5737 and RFC 2544), so they never belong to
real people. Nothing is sent to any website.

The log mixes normal visitors with clearly labelled attack scenarios. The
file expected.json lists which attack each fake attacker IP is supposed to
trigger, so we can check the detector against known answers.

Usage:
    python tools/generate_sample_logs.py
    python tools/generate_sample_logs.py --out sample_logs/access.log --seed 7
"""

import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

NORMAL_PAGES = [
    "/", "/index.html", "/about", "/contact", "/products", "/products?id=12",
    "/products?id=7", "/blog/security-tips", "/static/css/site.css",
    "/static/js/app.js", "/images/logo.png", "/search?q=laptops", "/faq",
    "/login", "/account", "/cart",
    # Harmless requests that only LOOK a little like attacks.
    # A good detector must NOT flag these.
    "/blog/what-is-sql-injection", "/search?q=rock+and+roll",
    "/search?q=black+or+white", "/products?name=O%27Brien",
    "/blog/union-station-guide", "/docs/xss-prevention-guide",
    "/blog/script-writing-tips",
]

NORMAL_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36",
]

SCAN_PATHS = [
    "/admin", "/administrator", "/backup", "/old", "/test", "/dev", "/tmp",
    "/cgi-bin/test.cgi", "/uploads", "/files", "/config", "/setup.php",
    "/install.php", "/readme.txt", "/robots.txt~", "/server.old", "/db",
    "/data", "/private", "/secret", "/web.config", "/console", "/manager/html",
    "/.git/config", "/.env", "/phpmyadmin/", "/backup.sql", "/wp-admin/",
    "/user/login", "/api/v1/users", "/api/debug", "/status", "/info.php",
]


def _stamp(ts: datetime) -> str:
    """Apache timestamp without depending on the computer's language settings."""
    sign = "+" if ts.utcoffset() >= timedelta(0) else "-"
    offset = abs(ts.utcoffset())
    hh, mm = divmod(int(offset.total_seconds()) // 60, 60)
    return (f"{ts.day:02d}/{MONTHS[ts.month - 1]}/{ts.year}:"
            f"{ts.hour:02d}:{ts.minute:02d}:{ts.second:02d} {sign}{hh:02d}{mm:02d}")


def _line(ip, ts, method, path, status, size, agent, referer="-"):
    return (ts, f'{ip} - - [{_stamp(ts)}] "{method} {path} HTTP/1.1" '
                f'{status} {size} "{referer}" "{agent}"')


def generate(seed: int = 42, start: datetime = None, normal_count: int = 1500):
    """Return (log_lines, expected) where expected maps attacker IP -> rule keys."""
    rng = random.Random(seed)
    start = start or datetime(2026, 11, 26, 9, 0, 0, tzinfo=IST)
    rows = []
    expected = {}

    # ---- Normal traffic: 40 visitors over 6 hours --------------------------
    visitors = [f"198.18.0.{n}" for n in range(10, 50)]
    for _ in range(normal_count):
        ip = rng.choice(visitors)
        ts = start + timedelta(seconds=rng.randint(0, 6 * 3600))
        page = rng.choice(NORMAL_PAGES)
        status = rng.choices([200, 304, 301, 404], weights=[88, 6, 3, 3])[0]
        rows.append(_line(ip, ts, "GET", page, status,
                          rng.randint(300, 30000), rng.choice(NORMAL_AGENTS)))
    # A few honest users who mistype their password once or twice
    for ip in rng.sample(visitors, 6):
        ts = start + timedelta(seconds=rng.randint(0, 5 * 3600))
        agent = rng.choice(NORMAL_AGENTS)
        for _ in range(rng.randint(1, 2)):
            rows.append(_line(ip, ts, "POST", "/login", 401, 512, agent))
            ts += timedelta(seconds=rng.randint(8, 25))
        rows.append(_line(ip, ts, "POST", "/login", 302, 0, agent))

    # ---- Scenario 1: brute-force login -------------------------------------
    ip = "203.0.113.7"
    ts = start + timedelta(hours=2, minutes=10)
    agent = "python-requests/2.31.0"
    for _ in range(60):
        rows.append(_line(ip, ts, "POST", "/login", 401, 512, agent))
        ts += timedelta(seconds=rng.randint(2, 4))
    rows.append(_line(ip, ts, "POST", "/login", 302, 0, agent))
    expected[ip] = ["brute_force"]

    # ---- Scenario 2: SQL injection -----------------------------------------
    ip = "198.51.100.23"
    ts = start + timedelta(hours=3)
    payloads = [
        "/products?id=1' OR '1'='1",
        "/products?id=1%27%20OR%20%271%27%3D%271",
        "/search?q=1 UNION SELECT username,password FROM users--",
        "/search?q=1+UNION+ALL+SELECT+NULL,NULL--",
        "/item?id=1; DROP TABLE users;--",
        "/item?id=1 AND SLEEP(5)",
        "/item?id=1 AND 1=1",
        "/products?id=1 UNION SELECT table_name FROM information_schema.tables",
        "/login?user=admin'--&pass=x' OR 'a'='a",
        "/item?id=5%20UNION%20SELECT%20NULL--",
        "/products?id=2 AND 5=5",
        "/search?q=x' AND SLEEP(3)--",
        "/item?id=9 OR 1=1",
        "/products?id=1; EXEC xp_cmdshell('dir')",
    ]
    for path in payloads:
        rows.append(_line(ip, ts, "GET", path, rng.choice([200, 200, 500, 404]),
                          rng.randint(200, 9000), NORMAL_AGENTS[1]))
        ts += timedelta(seconds=rng.randint(5, 20))
    expected[ip] = ["sql_injection"]

    # ---- Scenario 3: directory traversal -----------------------------------
    ip = "192.0.2.44"
    ts = start + timedelta(hours=1, minutes=20)
    for path in [
        "/download?file=../../../../etc/passwd",
        "/static/..%2f..%2f..%2fetc/passwd",
        "/files?path=..\\..\\windows\\win.ini",
        "/../../../boot.ini",
        "/download?file=%252e%252e%252f%252e%252e%252fetc/shadow",
        "/view?doc=../../../../proc/self/environ",
    ]:
        rows.append(_line(ip, ts, "GET", path, rng.choice([400, 403, 404]),
                          rng.randint(150, 600), NORMAL_AGENTS[0]))
        ts += timedelta(seconds=rng.randint(3, 15))
    expected[ip] = ["path_traversal"]

    # ---- Scenario 4: cross-site scripting ----------------------------------
    ip = "198.51.100.77"
    ts = start + timedelta(hours=4, minutes=5)
    for path in [
        "/search?q=<script>alert(1)</script>",
        "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
        "/comment?text=<img src=x onerror=alert(1)>",
        "/redirect?url=javascript:alert(1)",
        "/profile?name=<svg onload=alert(1)>",
    ]:
        rows.append(_line(ip, ts, "GET", path, rng.choice([200, 400]),
                          rng.randint(200, 5000), NORMAL_AGENTS[3]))
        ts += timedelta(seconds=rng.randint(4, 12))
    expected[ip] = ["xss"]

    # ---- Scenario 5: scanner tool + burst of 404 errors ---------------------
    ip = "203.0.113.99"
    ts = start + timedelta(hours=5, minutes=2)
    agent = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)"
    for i in range(90):
        path = SCAN_PATHS[i % len(SCAN_PATHS)] + ("" if i < len(SCAN_PATHS) else f"?v={i}")
        rows.append(_line(ip, ts, "GET", path, rng.choices([404, 403, 200], weights=[90, 8, 2])[0],
                          rng.randint(150, 700), agent))
        ts += timedelta(milliseconds=rng.randint(300, 900))
    expected[ip] = ["scanner", "error_spike", "sensitive_probe"]

    # ---- Scenario 6: only probes sensitive files (slow, quiet) -------------
    ip = "192.0.2.88"
    ts = start + timedelta(hours=0, minutes=40)
    for path in ["/.env", "/.git/config", "/backup.sql", "/phpmyadmin/"]:
        rows.append(_line(ip, ts, "GET", path, 404, 196, NORMAL_AGENTS[2]))
        ts += timedelta(minutes=rng.randint(3, 8))
    expected[ip] = ["sensitive_probe"]

    # ---- Scenario 7: mixed attack from one source ---------------------------
    # brute force -> directory guessing -> SQL injection (for correlation)
    ip = "203.0.113.150"
    ts = start + timedelta(hours=4, minutes=30)
    agent = "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0"
    for _ in range(25):
        rows.append(_line(ip, ts, "POST", "/login", 401, 512, agent))
        ts += timedelta(seconds=rng.randint(2, 4))
    ts += timedelta(seconds=20)
    for i in range(40):
        rows.append(_line(ip, ts, "GET", f"/guess{i}/index.php", 404, 196, agent))
        ts += timedelta(seconds=rng.randint(1, 2))
    ts += timedelta(seconds=15)
    for path in ["/item?id=1' OR '1'='1", "/item?id=1 UNION SELECT NULL,NULL--",
                 "/search?q=x' AND SLEEP(4)--", "/item?id=3 OR 2=2",
                 "/item?id=1; DROP TABLE orders;--"]:
        rows.append(_line(ip, ts, "GET", path, 200, 4100, agent))
        ts += timedelta(seconds=rng.randint(3, 9))
    expected[ip] = ["brute_force", "error_spike", "sql_injection"]

    # ---- A quiet visitor used to test the blocklist -------------------------
    ip = "192.0.2.200"
    ts = start + timedelta(hours=1)
    for path in ["/", "/products", "/about"]:
        rows.append(_line(ip, ts, "GET", path, 200, 5000, NORMAL_AGENTS[0]))
        ts += timedelta(minutes=2)

    rows.sort(key=lambda row: row[0])
    return [text for _, text in rows], expected


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic test logs.")
    parser.add_argument("--out", default=os.path.join("sample_logs", "access.log"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    lines, expected = generate(args.seed)
    folder = os.path.dirname(args.out)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    expected_path = os.path.join(folder or ".", "expected.json")
    with open(expected_path, "w", encoding="utf-8") as handle:
        json.dump(expected, handle, indent=2)

    print(f"Wrote {len(lines)} SYNTHETIC log lines to {args.out}")
    print(f"Wrote the answer key to {expected_path}")


if __name__ == "__main__":
    main()
