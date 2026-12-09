"""Alerts: tell people when a scan finds High (or Medium) risk IP addresses."""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, url_for)
from flask_login import current_user, login_required

from .extensions import db
from .mailer import clean_header, deliver
from .models import Alert, StoredIpRisk, User

bp = Blueprint("alerts", __name__, url_prefix="/alerts")

KEEP_PER_USER = 100          # old alerts beyond this are tidied away


def _wants(user, high: int, medium: int) -> bool:
    if user.alert_level_pref == "medium":
        return high + medium > 0
    return high > 0


def notify_scan(upload, send_email: bool = True) -> list:
    """Create in-app alerts for everyone who asked for them.

    Returns the emails to send (call mailer.deliver AFTER the database commit).
    An earlier unread alert for the same file is replaced, so a re-scan does
    not pile up duplicates.
    """
    if upload.status != "done":
        return []
    high, medium = upload.high_count or 0, upload.medium_count or 0
    if high + medium == 0:
        return []
    level = "High" if high else "Medium"
    name = clean_header(upload.original_name, 80)
    title = (f"{high} High-risk IP{'s' if high != 1 else ''} in {name}" if high
             else f"{medium} Medium-risk IP{'s' if medium != 1 else ''} in {name}")
    top = (StoredIpRisk.query.filter_by(upload_id=upload.id)
           .filter(StoredIpRisk.level.in_(("High", "Medium")))
           .order_by(StoredIpRisk.score.desc(), StoredIpRisk.ip).limit(3).all())
    message = ("Top: " + ", ".join(f"{r.ip} (score {r.score})" for r in top)
               + f". Totals: {high} High, {medium} Medium.")
    base = (current_app.config.get("APP_BASE_URL") or "").rstrip("/")
    link = f"{base}{url_for('main.detail', upload_id=upload.id)}" if base else ""

    emails = []
    for user in User.query.filter_by(is_active_account=True).all():
        if not _wants(user, high, medium):
            continue
        if user.alert_in_app_pref:
            Alert.query.filter_by(user_id=user.id, upload_id=upload.id,
                                  is_read=False).delete()
            db.session.add(Alert(user_id=user.id, upload_id=upload.id, level=level,
                                 title=title, message=message))
        if send_email and user.alert_email_pref:
            body = (f"{title}\n\n{message}\n\n"
                    + (f"Open the scan: {link}\n\n" if link else "")
                    + "You get this because email alerts are on in your LogSentinel "
                      "settings. A risk score helps you prioritise; it is not proof "
                      "of who did what.")
            emails.append((user.email, f"[LogSentinel] {title}", body))
    db.session.flush()
    _tidy()
    return emails


def _tidy() -> None:
    for user_id, in db.session.query(Alert.user_id).distinct().all():
        old = (Alert.query.filter_by(user_id=user_id).order_by(Alert.id.desc())
               .offset(KEEP_PER_USER).all())
        for row in old:
            db.session.delete(row)


def finish_scan(upload, send_email: bool = True) -> None:
    """Commit alerts together with the scan, then send any emails."""
    emails = notify_scan(upload, send_email)
    db.session.commit()
    deliver(current_app._get_current_object(), emails)


@bp.route("/")
@login_required
def index():
    rows = (Alert.query.filter_by(user_id=current_user.id)
            .order_by(Alert.id.desc()).limit(KEEP_PER_USER).all())
    return render_template("alerts.html", alerts=rows)


@bp.route("/<int:alert_id>/open")
@login_required
def open_alert(alert_id):
    alert = Alert.query.filter_by(id=alert_id, user_id=current_user.id).first_or_404()
    alert.is_read = True
    db.session.commit()
    return redirect(url_for("main.detail", upload_id=alert.upload_id))


@bp.route("/read-all", methods=["POST"])
@login_required
def read_all():
    Alert.query.filter_by(user_id=current_user.id, is_read=False).update({"is_read": True})
    db.session.commit()
    flash("All alerts marked as read.", "success")
    return redirect(url_for("alerts.index"))
