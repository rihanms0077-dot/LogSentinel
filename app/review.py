"""Reviewing findings, incidents, and re-scanning with updated lists and rules."""

import os

from flask import (Blueprint, abort, current_app, flash, redirect, request,
                   render_template, url_for)
from flask_login import current_user, login_required

from .extensions import db
from .forms import ReviewForm
from .incidents import build_incidents
from .main import _get_upload
from .models import IpListEntry, StoredFinding, utcnow
from .scanner_service import rescan_upload

bp = Blueprint("review", __name__)

VALID_STATUS = {"open", "confirmed", "false_positive"}
MAX_LIST_ENTRIES = 500


def _get_finding(finding_id: int) -> StoredFinding:
    finding = db.session.get(StoredFinding, finding_id)
    if finding is None:
        abort(404)
    _get_upload(finding.upload_id)          # 404 unless it is yours (or you are admin)
    return finding


@bp.route("/findings/<int:finding_id>/review", methods=["POST"])
@login_required
def review_finding(finding_id):
    finding = _get_finding(finding_id)
    form = ReviewForm()
    if form.validate_on_submit() and form.status.data in VALID_STATUS:
        finding.status = form.status.data
        finding.review_note = (form.note.data or "").strip() or None
        finding.reviewed_by_id = current_user.id
        finding.reviewed_at = utcnow()
        db.session.commit()
        flash("Review saved.", "success")
    else:
        flash("That review was not valid.", "error")
    return redirect(url_for("main.detail", upload_id=finding.upload_id)
                    + f"#finding-{finding.id}")


@bp.route("/findings/<int:finding_id>/iplist", methods=["POST"])
@login_required
def add_ip_from_finding(finding_id):
    """One-click: put this finding's IP on your whitelist or blocklist."""
    finding = _get_finding(finding_id)
    kind = request.form.get("kind")
    if kind not in ("whitelist", "blocklist"):
        abort(400)
    exists = IpListEntry.query.filter_by(user_id=current_user.id, ip=finding.ip,
                                         kind=kind).first()
    if exists:
        flash(f"{finding.ip} is already on your {kind}.", "info")
    elif IpListEntry.query.filter_by(user_id=current_user.id).count() >= MAX_LIST_ENTRIES:
        flash("Your lists are full. Remove some entries first.", "error")
    else:
        db.session.add(IpListEntry(user_id=current_user.id, ip=finding.ip, kind=kind,
                                   note="Added from a finding"))
        db.session.commit()
        flash(f"{finding.ip} added to your {kind}. Re-scan the file to apply it.",
              "success")
    return redirect(url_for("main.detail", upload_id=finding.upload_id))


@bp.route("/uploads/<int:upload_id>/rescan", methods=["POST"])
@login_required
def rescan(upload_id):
    upload = _get_upload(upload_id)
    if upload.user_id != current_user.id:
        flash("Only the owner of a file can re-scan it, because lists and rules "
              "belong to the owner.", "error")
        return redirect(url_for("main.detail", upload_id=upload.id))
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], upload.stored_name)
    if not os.path.exists(path):
        flash("The stored file is missing, so it cannot be re-scanned.", "error")
        return redirect(url_for("main.detail", upload_id=upload.id))
    rescan_upload(upload, path)
    db.session.commit()
    flash("Re-scanned with your current whitelist, blocklist and custom rules. "
          "Your reviews were kept.", "success")
    return redirect(url_for("main.detail", upload_id=upload.id))


@bp.route("/uploads/<int:upload_id>/incidents")
@login_required
def incidents(upload_id):
    upload = _get_upload(upload_id)
    if upload.status != "done":
        flash("This file has no scan results.", "error")
        return redirect(url_for("main.detail", upload_id=upload.id))
    findings = StoredFinding.query.filter_by(upload_id=upload.id).all()
    return render_template("incidents.html", upload=upload,
                           incidents=build_incidents(findings))
