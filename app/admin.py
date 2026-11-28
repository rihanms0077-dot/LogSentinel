from functools import wraps

from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from .extensions import db
from .models import ROLE_ADMIN, ROLE_ANALYST, LogUpload, User

bp = Blueprint("admin", __name__, url_prefix="/admin")


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapper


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
