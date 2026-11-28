"""Connects the detection engine (sentinel/) to the database."""

import json

from sentinel import analyze, parse_file

from .extensions import db
from .models import StoredFinding, StoredIpRisk


def scan_upload(upload, path: str) -> None:
    """Parse and analyse one stored file, then save the results on `upload`."""
    try:
        entries, skipped = parse_file(path)
    except Exception:                                   # unreadable file
        upload.status = "failed"
        upload.error = "The file could not be read."
        return

    if not entries:
        upload.status = "failed"
        upload.error = ("No valid log lines found. LogSentinel reads Apache / "
                        "Nginx 'combined' access logs.")
        upload.skipped_lines = skipped
        return

    result = analyze(entries, skipped_lines=skipped)

    upload.total_entries = result.total_entries
    upload.skipped_lines = result.skipped_lines
    upload.unique_ips = result.unique_ips
    upload.period_start = result.start.isoformat() if result.start else None
    upload.period_end = result.end.isoformat() if result.end else None
    upload.high_count = sum(1 for r in result.ip_risks if r.level == "High")
    upload.medium_count = sum(1 for r in result.ip_risks if r.level == "Medium")
    upload.low_count = sum(1 for r in result.ip_risks if r.level == "Low")
    upload.summary_json = json.dumps({
        "attack_summary": result.attack_summary,
        "timeline": result.timeline,
        "status_counts": result.status_counts,
    })

    for risk in result.ip_risks:
        db.session.add(StoredIpRisk(upload=upload, ip=risk.ip, score=risk.score,
                                    level=risk.level, request_count=risk.request_count))
    for f in result.findings:
        db.session.add(StoredFinding(
            upload=upload, ip=f.ip, rule_key=f.rule_key, name=f.name,
            severity=f.severity, count=f.count, points=f.points,
            first_seen=f.first_seen.isoformat(), last_seen=f.last_seen.isoformat(),
            mitre_id=f.mitre_id, mitre_name=f.mitre_name, tactic=f.tactic,
            evidence_json=json.dumps(f.evidence), notes_json=json.dumps(f.notes),
        ))
    upload.status = "done"
    upload.error = None
