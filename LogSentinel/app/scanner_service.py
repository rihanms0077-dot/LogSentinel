"""Connects the detection engine (sentinel/) to the database."""

import json

from sentinel import analyze, parse_file

from .extensions import db
from .models import CustomRuleRow, IpListEntry, StoredFinding, StoredIpRisk


def workspace_scan_settings():
    """The shared whitelist, blocklist and enabled custom rules (set by admins)."""
    entries = IpListEntry.query.order_by(IpListEntry.id).all()
    whitelist = [e.ip for e in entries if e.kind == "whitelist"]
    blocklist = [e.ip for e in entries if e.kind == "blocklist"]
    rules, seen = [], set()
    for r in CustomRuleRow.query.filter_by(enabled=True).order_by(CustomRuleRow.id).all():
        if r.name not in seen:                  # the engine needs unique rule names
            seen.add(r.name)
            rules.append(r.to_rule_dict())
    return whitelist, blocklist, rules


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

    whitelist, blocklist, rules = workspace_scan_settings()
    result = analyze(entries, whitelist=whitelist, blocklist=blocklist,
                     custom_rules=rules, skipped_lines=skipped)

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


def rescan_upload(upload, path: str) -> None:
    """Scan the stored file again with the current lists and rules.

    Reviews you already made (confirmed / false positive, with notes) are kept
    for findings that still exist.
    """
    kept = {(f.ip, f.rule_key, f.name): (f.status, f.review_note, f.reviewed_by_id,
                                         f.reviewed_at) for f in upload.findings}
    for row in list(upload.findings) + list(upload.ip_risks):
        db.session.delete(row)
    db.session.flush()
    db.session.refresh(upload)

    scan_upload(upload, path)
    db.session.flush()

    for f in StoredFinding.query.filter_by(upload_id=upload.id).all():
        old = kept.get((f.ip, f.rule_key, f.name))
        if old:
            f.status, f.review_note, f.reviewed_by_id, f.reviewed_at = old
