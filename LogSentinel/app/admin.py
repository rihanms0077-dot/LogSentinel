import re

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user

from .ratelimit import rate_limit
from .extensions import db
from .forms import EMAIL_PATTERN, password_problem
from .models import ROLE_ADMIN, ROLE_ANALYST, LogUpload, User
from .permissions import admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _admin_count() -> int:
    return User.query.filter_by(role=ROLE_ADMIN, is_active_account=True).count()


@bp.route("/users")
@admin_required
def users():
    rows = User.query.order_by(User.created_at).all()
    counts = {u.id: LogUpload.query.filter_by(user_id=u.id).count() for u in rows}
    return render_template("admin/users.html", users=rows, counts=counts)


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def toggle_role(user_id):
    user = db.get_or_404(User, user_id)
    if user.role == ROLE_ADMIN:
        if _admin_count() <= 1:
            flash("There must always be at least one active administrator.", "error")
            return redirect(url_for("admin.users"))
        user.role = ROLE_ANALYST
    else:
        user.role = ROLE_ADMIN
    db.session.commit()
    flash(f"{user.username} is now {user.role}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/active", methods=["POST"])
@admin_required
def toggle_active(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users"))
    if user.is_active_account and user.role == ROLE_ADMIN and _admin_count() <= 1:
        flash("There must always be at least one active administrator.", "error")
        return redirect(url_for("admin.users"))
    user.is_active_account = not user.is_active_account
    db.session.commit()
    flash(f"{user.username} is now {'active' if user.is_active_account else 'disabled'}.",
          "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/create", methods=["POST"])
@rate_limit("create-user", 30, 600)
@admin_required
def create_user():
    username = request.form.get("username", "").strip().lower()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    role = request.form.get("role", ROLE_ANALYST)
    error = None
    if not re.match(r"^[a-z0-9_.-]{3,30}$", username):
        error = "Username: 3 to 30 letters, numbers, dot, dash or underscore."
    elif len(email) > 120 or not re.match(EMAIL_PATTERN, email):
        error = "Enter a valid email address."
    elif role not in (ROLE_ADMIN, ROLE_ANALYST):
        error = "Choose a role."
    elif password_problem(password, username):
        error = password_problem(password, username)
    elif User.query.filter_by(username=username).first():
        error = "That username is taken."
    elif User.query.filter_by(email=email).first():
        error = "That email is already registered."
    if error:
        flash(error, "error")
        return redirect(url_for("admin.users"))
    user = User(username=username, email=email, role=role, must_change_password=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    flash(f"Account '{username}' created as {role}. Give them the temporary password; "
          "they must change it at first sign-in.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def reset_password(user_id):
    user = db.get_or_404(User, user_id)
    password = request.form.get("password", "")
    problem = password_problem(password, user.username)
    if problem:
        flash(problem, "error")
        return redirect(url_for("admin.users"))
    user.set_password(password)
    user.must_change_password = True
    user.failed_logins = 0
    user.locked_until = None
    db.session.commit()
    flash(f"Temporary password set for {user.username}. They must change it at next sign-in.",
          "success")
    return redirect(url_for("admin.users"))
