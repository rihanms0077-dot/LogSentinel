"""Your settings: appearance, display, and account."""

import os

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, url_for)
from flask_login import current_user, login_required, logout_user
from sqlalchemy import func

from .ratelimit import rate_limit
from .extensions import db
from .forms import EMAIL_PATTERN, password_problem
from .mailer import mail_configured, send_message
from .models import (ALERT_LEVELS, PAGE_SIZES, ROLE_ADMIN, TEXT_SIZES, THEMES, TIME_MODES,
                     CustomRuleRow, IpListEntry, LogUpload, User)
from .permissions import admin_required

import re

bp = Blueprint("settings", __name__, url_prefix="/settings")


def _back():
    return redirect(url_for("settings.index"))


def _password_ok() -> bool:
    return current_user.check_password(request.form.get("current_password", ""))


def delete_uploads_of(user) -> int:
    """Remove a user's uploaded files from disk and their scan rows."""
    folder = current_app.config["UPLOAD_FOLDER"]
    count = 0
    for upload in list(user.uploads):
        path = os.path.join(folder, upload.stored_name)
        if os.path.exists(path):
            os.remove(path)
        db.session.delete(upload)
        count += 1
    return count


@bp.route("/")
@login_required
def index():
    return render_template("settings.html", themes=THEMES, text_sizes=TEXT_SIZES,
                           time_modes=TIME_MODES, page_sizes=PAGE_SIZES,
                           mail_ready=mail_configured(current_app.config),
                           upload_count=LogUpload.query.filter_by(user_id=current_user.id).count())


@bp.route("/appearance", methods=["POST"])
@login_required
def appearance():
    theme = request.form.get("theme")
    text = request.form.get("text_size")
    if theme not in THEMES or text not in TEXT_SIZES:
        flash("That choice is not valid.", "error")
        return _back()
    current_user.theme = theme
    current_user.text_size = text
    current_user.compact = request.form.get("compact") == "on"
    db.session.commit()
    flash("Appearance saved.", "success")
    return _back()


@bp.route("/display", methods=["POST"])
@login_required
def display():
    mode = request.form.get("time_display")
    try:
        size = int(request.form.get("page_size", ""))
    except ValueError:
        size = 0
    if mode not in TIME_MODES or size not in PAGE_SIZES:
        flash("That choice is not valid.", "error")
        return _back()
    current_user.time_display = mode
    current_user.page_size = size
    db.session.commit()
    flash("Display settings saved.", "success")
    return _back()


@bp.route("/alerts", methods=["POST"])
@login_required
def alerts():
    level = request.form.get("alert_level")
    if level not in ALERT_LEVELS:
        flash("That choice is not valid.", "error")
        return _back()
    current_user.alert_in_app = request.form.get("alert_in_app") == "on"
    current_user.alert_email = request.form.get("alert_email") == "on"
    current_user.alert_level = level
    db.session.commit()
    flash("Alert settings saved.", "success")
    return _back()


@bp.route("/alerts/test", methods=["POST"])
@rate_limit("test-email", 5, 600)
@login_required
def alerts_test():
    if not mail_configured(current_app.config):
        flash("Email is not set up on this server yet (see the README, Email alerts).", "error")
        return _back()
    try:
        send_message(current_app.config, current_user.email,
                     "[LogSentinel] Test email",
                     "This is a test from LogSentinel. If you can read it, email alerts work.")
    except Exception as exc:
        flash(f"Could not send the test email ({type(exc).__name__}). "
              "Check the mail settings in your .env file.", "error")
    else:
        flash(f"Test email sent to {current_user.email}.", "success")
    return _back()


@bp.route("/password", methods=["POST"])
@login_required
def password():
    if not _password_ok():
        flash("Your current password is wrong.", "error")
        return _back()
    new = request.form.get("new_password", "")
    if new != request.form.get("confirm_password", ""):
        flash("The new passwords do not match.", "error")
        return _back()
    problem = password_problem(new, current_user.username)
    if problem:
        flash(problem, "error")
        return _back()
    current_user.set_password(new)
    current_user.must_change_password = False
    db.session.commit()
    flash("Password changed.", "success")
    return _back()


@bp.route("/email", methods=["POST"])
@login_required
def email():
    if not _password_ok():
        flash("Your current password is wrong.", "error")
        return _back()
    new = (request.form.get("email", "")).strip().lower()
    if len(new) > 120 or not re.match(EMAIL_PATTERN, new):
        flash("Enter a valid email address.", "error")
        return _back()
    taken = User.query.filter(User.email == new, User.id != current_user.id).first()
    if taken:
        flash("That email is already registered.", "error")
        return _back()
    current_user.email = new
    db.session.commit()
    flash("Email updated.", "success")
    return _back()


@bp.route("/delete-uploads", methods=["POST"])
@admin_required
def delete_uploads():
    if not _password_ok():
        flash("Your current password is wrong.", "error")
        return _back()
    count = delete_uploads_of(current_user)
    db.session.commit()
    flash(f"Deleted {count} upload{'' if count == 1 else 's'} and their results.", "info")
    return _back()


@bp.route("/delete-account", methods=["POST"])
@login_required
def delete_account():
    if not _password_ok():
        flash("Your current password is wrong.", "error")
        return _back()
    if request.form.get("confirm", "").strip() != "DELETE":
        flash("Type DELETE in capital letters to confirm.", "error")
        return _back()
    if current_user.role == ROLE_ADMIN:
        others = User.query.filter(User.role == ROLE_ADMIN, User.is_active_account.is_(True),
                                   User.id != current_user.id).count()
        if others == 0:
            flash("You are the only administrator. Make someone else an administrator "
                  "first, then delete your account.", "error")
            return _back()
    user = db.session.get(User, current_user.id)
    # The workspace is shared, so logs, lists and rules this account created stay
    # and are handed to another administrator.
    heir = (User.query.filter(User.role == ROLE_ADMIN, User.is_active_account.is_(True),
                              User.id != user.id).order_by(User.id).first())
    if heir is None:
        flash("There is no administrator to take over the shared data, so the account "
              "cannot be deleted.", "error")
        return _back()
    for model in (LogUpload, IpListEntry, CustomRuleRow):
        model.query.filter_by(user_id=user.id).update({"user_id": heir.id})
    db.session.expire(user)
    db.session.delete(user)
    db.session.commit()
    logout_user()
    flash("Your account was deleted.", "info")
    return redirect(url_for("auth.login"))
