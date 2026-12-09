from urllib.parse import urlparse

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, url_for)
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import func

from .ratelimit import rate_limit
from .extensions import db
from .forms import LoginForm, RegisterForm
from .models import ROLE_ADMIN, ROLE_ANALYST, User

bp = Blueprint("auth", __name__)

# A real hash to compare against when the user does not exist, so a missing
# account and a wrong password take about the same time.
_DUMMY = User(password_hash="x")
_DUMMY.set_password("not-a-real-password")


def _safe_next(target):
    """Only follow redirects that stay on this site."""
    if not target:
        return None
    parts = urlparse(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    return target


@bp.route("/register", methods=["GET", "POST"])
@rate_limit("register", 10, 3600)
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    first_user = db.session.query(func.count(User.id)).scalar() == 0
    if not (first_user or current_app.config["REGISTRATION_OPEN"]):
        flash("Sign-up is closed. Ask an administrator to create an account for you.", "error")
        return redirect(url_for("auth.login"))

    form = RegisterForm()
    if form.validate_on_submit():
        username = form.username.data.strip().lower()
        email = form.email.data.strip().lower()
        if User.query.filter_by(username=username).first():
            form.username.errors.append("That username is taken.")
        elif User.query.filter_by(email=email).first():
            form.email.errors.append("That email is already registered.")
        else:
            user = User(username=username, email=email,
                        role=ROLE_ADMIN if first_user else ROLE_ANALYST)
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            flash("Account created. You can sign in now."
                  + (" You are the administrator." if first_user else ""), "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form, first_user=first_user)


@bp.route("/login", methods=["GET", "POST"])
@rate_limit("login", 30, 600)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    form = LoginForm()
    if form.validate_on_submit():
        identity = form.identity.data.strip().lower()
        user = User.query.filter(
            (User.username == identity) | (User.email == identity)).first()

        if user is None:
            _DUMMY.check_password(form.password.data)
            flash("Wrong username or password.", "error")
        elif user.is_locked():
            flash("Too many failed attempts. Please try again in a few minutes.", "error")
        elif not user.check_password(form.password.data):
            user.register_failed_login(current_app.config["MAX_FAILED_LOGINS"],
                                       current_app.config["LOCK_MINUTES"])
            db.session.commit()
            flash("Wrong username or password.", "error")
        elif not user.is_active:
            flash("This account has been disabled. Contact an administrator.", "error")
        else:
            user.register_success()
            db.session.commit()
            login_user(user)
            if user.must_change_pref:
                flash("Please choose a new password before you continue.", "info")
                return redirect(url_for("settings.index"))
            return redirect(_safe_next(request.args.get("next")) or url_for("main.index"))
    return render_template("auth/login.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
