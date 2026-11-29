"""Looking closer at one source IP and searching the raw requests.

The parsed requests are not stored in the database (only findings are), so
these pages read the stored log file again. Everything shown is escaped by the
templates, so attack text inside a log can never run in the browser.
"""

import ipaddress
import os
from collections import Counter

from flask import Blueprint, abort, current_app, render_template, request, url_for
from flask_login import current_user, login_required

from sentinel import parse_file

from .incidents import build_incidents
from .main import _get_upload
from .models import StoredFinding

bp = Blueprint("investigate", __name__)

STATUS_CLASSES = {"2xx": (200, 299), "3xx": (300, 399), "4xx": (400, 499), "5xx": (500, 599)}


def load_entries(upload):
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], upload.stored_name)
    if not os.path.exists(path):
        return None
    entries, _skipped = parse_file(path)
    return entries


def _clean_ip(text: str):
    try:
        return str(ipaddress.ip_address((text or "").strip()))
    except ValueError:
        return None


def _status_matches(status: int, wanted: str) -> bool:
    wanted = wanted.strip().lower()
    if wanted in STATUS_CLASSES:
        low, high = STATUS_CLASSES[wanted]
        return low <= status <= high
    return wanted.isdigit() and status == int(wanted)


def filter_entries(entries, ip="", status="", method="", text=""):
    """Plain filtering: exact IP, status or status class, method, and a
    case-insensitive substring of the path or user agent. No regex."""
    text = text.strip().lower()
    method = method.strip().upper()
    out = []
    for e in entries:
        if ip and e.ip != ip:
            continue
        if status and not _status_matches(e.status, status):
            continue
        if method and e.method.upper() != method:
            continue
        if text and text not in e.path.lower() and text not in e.agent.lower():
            continue
        out.append(e)
    return out


@bp.route("/uploads/<int:upload_id>/ip/<ip_text>")
@login_required
def ip_profile(upload_id, ip_text):
    upload = _get_upload(upload_id)
    ip = _clean_ip(ip_text)
    if ip is None or upload.status != "done":
        abort(404)
    entries = load_entries(upload)
    if entries is None:
        abort(404)
    mine = [e for e in entries if e.ip == ip]
    findings = StoredFinding.query.filter_by(upload_id=upload.id, ip=ip).all()
    if not mine and not findings:
        abort(404)

    incident = (build_incidents(findings) or [None])[0]
    statuses = Counter(f"{e.status // 100}xx" for e in mine)
    methods = Counter(e.method for e in mine)
    paths = Counter(e.path.split("?", 1)[0] for e in mine).most_common(10)
    agents = Counter(e.agent for e in mine).most_common(5)

    # Requests per minute, to see bursts
    to_text = current_app.jinja_env.filters["fmt_dt"]
    per_minute = Counter(to_text(e.time, "%H:%M") for e in mine)
    busiest = per_minute.most_common(1)[0] if per_minute else None

    ordered = sorted(mine, key=lambda e: e.time)
    return render_template(
        "ip_profile.html", upload=upload, ip=ip, total=len(mine),
        first=ordered[0].time if ordered else None,
        last=ordered[-1].time if ordered else None,
        statuses=sorted(statuses.items()), methods=methods.most_common(),
        paths=paths, agents=agents, busiest=busiest,
        sample=ordered[:20], incident=incident, findings=findings,
        share=(len(mine) / len(entries) * 100) if entries else 0)


@bp.route("/uploads/<int:upload_id>/requests")
@login_required
def explorer(upload_id):
    upload = _get_upload(upload_id)
    if upload.status != "done":
        abort(404)
    entries = load_entries(upload)
    if entries is None:
        abort(404)

    ip_raw = request.args.get("ip", "").strip()
    ip = _clean_ip(ip_raw) if ip_raw else ""
    bad_ip = bool(ip_raw) and ip is None
    status = request.args.get("status", "").strip()[:4]
    method = request.args.get("method", "").strip()[:10]
    text = request.args.get("q", "").strip()[:100]
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1

    matched = [] if bad_ip else filter_entries(entries, ip or "", status, method, text)
    matched.sort(key=lambda e: (e.time, e.line_no))
    size = current_user.page_pref
    pages = max(1, -(-len(matched) // size))
    page = min(page, pages)
    shown = matched[(page - 1) * size: page * size]

    args = {k: v for k, v in (("ip", ip_raw), ("status", status), ("method", method),
                              ("q", text)) if v}
    return render_template(
        "explorer.html", upload=upload, rows=shown, total=len(matched),
        all_total=len(entries), page=page, pages=pages, args=args,
        bad_ip=bad_ip, ip=ip_raw, status=status, method=method, q=text)
