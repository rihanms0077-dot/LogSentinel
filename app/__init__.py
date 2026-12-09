"""LogSentinel web application."""

import os

from flask import Flask, render_template
from flask_wtf.csrf import CSRFError

from .config import Config
from .extensions import csrf, db, login_manager


def create_app(overrides: dict = None) -> Flask:
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    if app.config.get("TRUST_PROXY"):        # hosted behind one proxy: use the real visitor address
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    from . import admin, alerts, auth, investigate, main, reports, review, rules, settings
    app.register_blueprint(auth.bp)
    app.register_blueprint(main.bp)
    app.register_blueprint(review.bp)
    app.register_blueprint(investigate.bp)
    app.register_blueprint(reports.bp)
    app.register_blueprint(settings.bp)
    app.register_blueprint(rules.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(alerts.bp)

    with app.app_context():
        from . import models  # noqa: F401  (registers the tables)
        db.create_all()
        from .migrate import add_missing_columns
        add_missing_columns()

    from datetime import datetime, timedelta, timezone
    from flask_login import current_user

    zones = {"ist": timezone(timedelta(hours=5, minutes=30)), "utc": timezone.utc}
    labels = {"log": "as written in the log", "utc": "UTC", "ist": "India time (IST)"}

    def _mode():
        try:
            return current_user.time_pref if current_user.is_authenticated else "log"
        except Exception:
            return "log"

    def _convert(value):
        """Return an aware datetime in the user's chosen display zone, or None."""
        if isinstance(value, str):
            try:
                value = datetime.fromisoformat(value)
            except ValueError:
                return None
        if not isinstance(value, datetime):
            return None
        if value.tzinfo is None:                 # database times are UTC
            value = value.replace(tzinfo=timezone.utc)
        zone = zones.get(_mode())
        return value.astimezone(zone) if zone else value

    @app.template_filter("pretty_time")
    def pretty_time(value):
        """ISO text -> '2026-11-26 18:49:01' in the user's chosen time zone."""
        if not value:
            return "-"
        converted = _convert(value)
        return converted.strftime("%Y-%m-%d %H:%M:%S") if converted else str(value)[:19]

    @app.template_filter("fmt_dt")
    def fmt_dt(value, pattern="%Y-%m-%d %H:%M"):
        converted = _convert(value)
        return converted.strftime(pattern) if converted else "-"

    from .models import User as _User

    @app.context_processor
    def registration_context():
        try:
            first = db.session.query(db.func.count(_User.id)).scalar() == 0
        except Exception:
            first = False
        return {"registration_available": first or app.config["REGISTRATION_OPEN"]}

    @app.context_processor
    def alert_context():
        if not current_user.is_authenticated:
            return {"unread_alerts": 0}
        from .models import Alert
        try:
            count = Alert.query.filter_by(user_id=current_user.id, is_read=False).count()
        except Exception:
            count = 0
        return {"unread_alerts": count}

    @app.before_request
    def force_password_change():
        """An account with a temporary password can only change it (or sign out)."""
        from flask import redirect, request, url_for
        if (current_user.is_authenticated and current_user.must_change_pref
                and request.endpoint not in ("settings.index", "settings.password",
                                             "auth.logout", "static")):
            return redirect(url_for("settings.index"))

    @app.context_processor
    def time_context():
        mode = _mode()
        return {"time_label": labels.get(mode, labels["log"]),
                "upload_label": "IST" if mode == "ist" else "UTC"}

    @app.template_filter("pretty_size")
    def pretty_size(value):
        value = value or 0
        for unit in ("B", "KB", "MB"):
            if value < 1024 or unit == "MB":
                return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'")
        return response

    @app.errorhandler(429)
    def too_many(error):
        wait = getattr(error, "description", "") or ""
        extra = f" Try again in about {wait} seconds." if str(wait).isdigit() else ""
        response = app.make_response(render_template(
            "error.html", code=429,
            message="Too many requests from your address." + extra))
        response.status_code = 429
        if str(wait).isdigit():
            response.headers["Retry-After"] = str(wait)
        return response

    @app.errorhandler(403)
    def forbidden(_):
        return render_template("error.html", code=403,
                               message="You do not have permission to view this page."), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", code=404,
                               message="That page does not exist."), 404

    @app.errorhandler(413)
    def too_large(_):
        return render_template("error.html", code=413,
                               message="That file is too large (limit 20 MB)."), 413

    @app.errorhandler(CSRFError)
    def csrf_error(_):
        return render_template("error.html", code=400,
                               message="Your session expired. Go back, refresh the page "
                                       "and try again."), 400

    return app
