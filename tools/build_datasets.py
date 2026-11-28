"""Build the SYNTHETIC practice datasets in datasets/.

    python tools/build_datasets.py

Every address comes from ranges reserved for documentation and testing
(RFC 5737 / RFC 2544), so no real person or organisation is involved.
Each .log has a matching .expected.json: the attackers we planted and the
rules that should catch them (the "answer key").
"""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from tools.generate_sample_logs import IST, generate  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "datasets")
NORMAL_PREFIX = "198.18.0."


def _ip(line: str) -> str:
    return line.split(" ", 1)[0]


def _write(name: str, lines, expected):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name + ".log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(OUT, name + ".expected.json"), "w", encoding="utf-8") as f:
        json.dump(expected, f, indent=2)
    print(f"{name}.log: {len(lines):,} lines, {len(expected)} planted attacker(s)")


def small_demo():
    """Short log for a quick live demo: three clear attacks, little noise."""
    lines, expected = generate(seed=11, normal_count=120)
    keep = {"203.0.113.7", "198.51.100.23", "203.0.113.99"}
    lines = [ln for ln in lines if _ip(ln) in keep or _ip(ln).startswith(NORMAL_PREFIX)]
    expected = {ip: v for ip, v in expected.items() if ip in keep}
    _write("01_demo_small", lines, expected)


def clean():
    """Normal traffic only. A good scanner should report nothing here."""
    lines, _ = generate(seed=5, normal_count=3000)
    lines = [ln for ln in lines if _ip(ln).startswith(NORMAL_PREFIX)]
    _write("02_clean_no_attacks", lines, {})


def busy_week():
    """Seven days of traffic. The same attackers come back on different days."""
    all_lines, expected = [], {}
    first = datetime(2026, 11, 16, 9, 0, 0, tzinfo=IST)
    for day in range(7):
        lines, exp = generate(seed=100 + day, start=first + timedelta(days=day),
                              normal_count=4000)
        all_lines.extend(lines)
        for ip, rules in exp.items():
            merged = expected.setdefault(ip, [])
            merged.extend(r for r in rules if r not in merged)
    _write("03_busy_week", all_lines, expected)


if __name__ == "__main__":
    small_demo()
    clean()
    busy_week()
