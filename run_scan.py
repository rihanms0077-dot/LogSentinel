"""Scan a log file from the command line and print a readable report.

Usage:
    python run_scan.py sample_logs/access.log
    python run_scan.py sample_logs/access.log --blocklist 192.0.2.200
"""

import argparse
import sys

from sentinel import analyze, parse_file


def main() -> int:
    parser = argparse.ArgumentParser(description="LogSentinel command-line scan")
    parser.add_argument("logfile", help="path to an Apache/Nginx access log")
    parser.add_argument("--whitelist", nargs="*", default=[], help="trusted IPs to ignore")
    parser.add_argument("--blocklist", nargs="*", default=[], help="IPs to flag on any request")
    parser.add_argument("--details", action="store_true",
                        help="also print evidence lines and fixes for every finding")
    args = parser.parse_args()

    try:
        entries, skipped = parse_file(args.logfile)
    except OSError as exc:
        print(f"Could not read the file: {exc}")
        return 1

    if not entries:
        print("No valid log lines were found. Is this an Apache/Nginx access log?")
        return 1

    result = analyze(entries, whitelist=args.whitelist, blocklist=args.blocklist,
                     skipped_lines=skipped)

    print("=" * 72)
    print("LOGSENTINEL SCAN REPORT")
    print("=" * 72)
    print(f"Log lines analysed : {result.total_entries}  (skipped: {result.skipped_lines})")
    print(f"Unique IP addresses: {result.unique_ips}")
    print(f"Time range         : {result.start:%Y-%m-%d %H:%M} to {result.end:%Y-%m-%d %H:%M}")
    print(f"Suspicious IPs     : {len(result.ip_risks)}")
    print(f"Total findings     : {len(result.findings)}")

    print("\nATTACK TYPES")
    print("-" * 72)
    for item in result.attack_summary:
        print(f"  {item['name']:<46} {item['hits']:>5} requests, {item['unique_ips']} IP(s)")

    print("\nSUSPICIOUS IP ADDRESSES (highest risk first)")
    print("-" * 72)
    for risk in result.ip_risks:
        print(f"\n{risk.ip:<16} risk {risk.score:>3}/100  [{risk.level}]  "
              f"({risk.request_count} requests in this log)")
        for f in risk.findings:
            mitre = f"  {f.mitre_id}" if f.mitre_id else ""
            print(f"   - {f.name}: {f.count} request(s), {f.severity}{mitre}")
            for note in f.notes:
                print(f"       note: {note}")
            if args.details:
                d = f.to_dict()
                print(f"       what: {d['what']}")
                print(f"       why : {d['why']}")
                for fix in d["fixes"]:
                    print(f"       fix : {fix}")
                for line in f.evidence[:3]:
                    print(f"       log : {line}")

    print("\nNote: scores are a prioritisation aid, not proof of who is behind an IP.")
    print("Rules only catch known patterns; review findings before acting on them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
