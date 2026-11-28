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

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    from . import admin, auth, main, review, rules
    app.register_blueprint(auth.bp)
    app.register_blueprint(main.bp)
    app.register_blueprint(review.bp)
    app.register_blueprint(rules.bp)
    app.register_blueprint(admin.bp)

    with app.app_context():
        from . import models  # noqa: F401  (registers the tables)
        db.create_all()
        from .migrate import add_missing_columns
        add_missing_columns()

    @app.template_filter("pretty_time")
    def pretty_time(value):
        """'2026-11-26T18:49:01+05:30' -> '2026-11-26 18:49:01'."""
        if not value:
            return "-"
        return str(value)[:19].replace("T", " ")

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
