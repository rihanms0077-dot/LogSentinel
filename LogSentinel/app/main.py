import hashlib
import os
import uuid

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect,
                   render_template, request, url_for)
from flask_login import current_user, login_required

from sentinel.remediation import get_remediation

from .ratelimit import rate_limit
from .extensions import db
from .forms import UploadForm
from .models import LogUpload, StoredFinding, StoredIpRisk
from .permissions import admin_required
from .alerts import finish_scan
from .scanner_service import scan_upload

bp = Blueprint("main", __name__)

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def _get_upload(upload_id: int) -> LogUpload:
    """Shared workspace: any signed-in user may view any upload."""
    upload = db.session.get(LogUpload, upload_id)
    if upload is None:
        abort(404)
    return upload


def _save_stream(file_storage, folder: str):
    """Write the upload to disk in chunks; return (stored_name, size, sha256)."""
    os.makedirs(folder, exist_ok=True)
    stored_name = uuid.uuid4().hex + ".log"
    path = os.path.join(folder, stored_name)
    digest = hashlib.sha256()
    size = 0
    first_chunk = b""
    with open(path, "wb") as out:
        while True:
            chunk = file_storage.stream.read(64 * 1024)
            if not chunk:
                break
            if not first_chunk:
                first_chunk = chunk[:4096]
            digest.update(chunk)
            size += len(chunk)
            out.write(chunk)
    return stored_name, path, size, digest.hexdigest(), first_chunk


@bp.route("/")
@login_required
def index():
    uploads = LogUpload.query.order_by(LogUpload.uploaded_at.desc()).all()
    totals = {
        "files": len(uploads),
        "high": sum(u.high_count or 0 for u in uploads),
        "medium": sum(u.medium_count or 0 for u in uploads),
        "entries": sum(u.total_entries or 0 for u in uploads),
    }
    return render_template("index.html", uploads=uploads, totals=totals)


@bp.route("/upload", methods=["GET", "POST"])
@rate_limit("upload", 12, 60)
@admin_required
def upload():
    form = UploadForm()
    if form.validate_on_submit():
        file = form.logfile.data
        original = os.path.basename((file.filename or "").replace("\\", "/")) or "upload.log"
        extension = original.rsplit(".", 1)[-1].lower() if "." in original else ""
        if extension not in current_app.config["ALLOWED_EXTENSIONS"]:
            flash("Only .log and .txt files are accepted.", "error")
            return render_template("upload.html", form=form)

        stored_name, path, size, sha, head = _save_stream(
            file, current_app.config["UPLOAD_FOLDER"])

        if size == 0:
            os.remove(path)
            flash("That file is empty.", "error")
            return render_template("upload.html", form=form)
        if b"\x00" in head:
            os.remove(path)
            flash("That does not look like a text log file.", "error")
            return render_template("upload.html", form=form)

        existing = LogUpload.query.filter_by(sha256=sha).first()
        if existing:
            os.remove(path)
            flash("This exact file (same SHA-256 fingerprint) was already uploaded. "
                  "Showing the earlier scan.", "info")
            return redirect(url_for("main.detail", upload_id=existing.id))

        record = LogUpload(user_id=current_user.id, original_name=original[:255],
                           stored_name=stored_name, size_bytes=size, sha256=sha)
        db.session.add(record)
        scan_upload(record, path)
        finish_scan(record)

        if record.status == "failed":
            flash(record.error or "The scan failed.", "error")
        else:
            flash("Scan complete.", "success")
        return redirect(url_for("main.detail", upload_id=record.id))
    return render_template("upload.html", form=form)


class _Source:
    """Lets _save_stream read a file on disk like an uploaded file."""
    def __init__(self, handle):
        self.stream = handle


@bp.route("/demo", methods=["POST"])
@rate_limit("demo", 6, 60)
@admin_required
def load_demo():
    """Scan the built-in simulated log, so the app can be shown without any file."""
    sample = os.path.join(os.path.dirname(current_app.root_path), "sample_logs", "access.log")
    if not os.path.isfile(sample):
        flash("The demo log (sample_logs/access.log) was not found on this server.", "error")
        return redirect(url_for("main.index"))
    with open(sample, "rb") as handle:
        stored_name, path, size, sha, _head = _save_stream(
            _Source(handle), current_app.config["UPLOAD_FOLDER"])
    existing = LogUpload.query.filter_by(sha256=sha).first()
    if existing:
        os.remove(path)
        flash("The demo data is already loaded. Showing it.", "info")
        return redirect(url_for("main.detail", upload_id=existing.id))
    record = LogUpload(user_id=current_user.id, original_name="demo_access.log",
                       stored_name=stored_name, size_bytes=size, sha256=sha)
    db.session.add(record)
    scan_upload(record, path)
    finish_scan(record)
    flash("Demo data loaded: simulated attacks from the built-in sample log.", "success")
    return redirect(url_for("main.detail", upload_id=record.id))


@bp.route("/uploads/<int:upload_id>")
@login_required
def detail(upload_id):
    upload = _get_upload(upload_id)
    findings = (StoredFinding.query.filter_by(upload_id=upload.id).all())
    findings.sort(key=lambda f: (f.status == "false_positive",
                                 SEVERITY_ORDER.get(f.severity, 3), -f.points, f.ip))
    review_counts = {
        "confirmed": sum(1 for f in findings if f.status == "confirmed"),
        "false_positive": sum(1 for f in findings if f.status == "false_positive"),
        "open": sum(1 for f in findings if f.status == "open"),
    }
    risks = (StoredIpRisk.query.filter_by(upload_id=upload.id)
             .order_by(StoredIpRisk.score.desc(), StoredIpRisk.ip).all())
    advice = {f.rule_key: get_remediation(f.rule_key) for f in findings}
    return render_template("detail.html", upload=upload, findings=findings,
                           risks=risks, advice=advice, review_counts=review_counts)


@bp.route("/uploads/<int:upload_id>/delete", methods=["POST"])
@admin_required
def delete(upload_id):
    upload = _get_upload(upload_id)
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], upload.stored_name)
    if os.path.exists(path):
        os.remove(path)
    name = upload.original_name
    db.session.delete(upload)
    db.session.commit()
    flash(f"{name} and its results were deleted.", "info")
    return redirect(url_for("main.index"))


@bp.route("/uploads/<int:upload_id>/dashboard")
@login_required
def dashboard(upload_id):
    upload = _get_upload(upload_id)
    if upload.status != "done":
        flash("This file has no scan results to chart.", "error")
        return redirect(url_for("main.detail", upload_id=upload.id))
    summary = upload.summary.get("attack_summary", [])
    fixes = []
    for item in summary:
        advice = get_remediation(item["key"])
        fixes.append({"item": item, "advice": advice})
    return render_template("dashboard.html", upload=upload, fixes=fixes)


@bp.route("/uploads/<int:upload_id>/charts.json")
@login_required
def charts_json(upload_id):
    """Data for the dashboard charts. Same access rule as the page itself."""
    upload = _get_upload(upload_id)
    summary = upload.summary
    top = (StoredIpRisk.query.filter_by(upload_id=upload.id)
           .order_by(StoredIpRisk.score.desc(), StoredIpRisk.ip).limit(10).all())
    return jsonify({
        "timeline": summary.get("timeline", []),
        "attack_summary": summary.get("attack_summary", []),
        "status_counts": summary.get("status_counts", {}),
        "top_ips": [{"ip": r.ip, "score": r.score, "level": r.level} for r in top],
        "levels": {"High": upload.high_count, "Medium": upload.medium_count,
                   "Low": upload.low_count},
    })
