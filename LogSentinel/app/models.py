"""Database tables."""

import json
from datetime import datetime, timedelta, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db, login_manager

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"

THEMES = ("system", "light", "dark")
TEXT_SIZES = ("small", "normal", "large")
TIME_MODES = ("log", "utc", "ist")
PAGE_SIZES = (25, 50, 100, 200)
ALERT_LEVELS = ("high", "medium")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default=ROLE_ANALYST)
    is_active_account = db.Column(db.Boolean, nullable=False, default=True)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    # Preferences. Nullable on purpose so older databases can add them safely;
    # the *_pref properties supply the defaults.
    theme = db.Column(db.String(10), nullable=True)
    text_size = db.Column(db.String(10), nullable=True)
    compact = db.Column(db.Boolean, nullable=True)
    time_display = db.Column(db.String(10), nullable=True)
    page_size = db.Column(db.Integer, nullable=True)
    must_change_password = db.Column(db.Boolean, nullable=True)
    alert_in_app = db.Column(db.Boolean, nullable=True)       # default: on
    alert_email = db.Column(db.Boolean, nullable=True)        # default: off
    alert_level = db.Column(db.String(10), nullable=True)     # "high" (default) or "medium"
    uploads = db.relationship("LogUpload", backref="owner", lazy=True,
                              cascade="all, delete-orphan")
    alerts = db.relationship("Alert", backref="user", lazy=True,
                             cascade="all, delete-orphan")

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    @property
    def is_active(self) -> bool:          # Flask-Login uses this name
        return self.is_active_account

    @property
    def theme_pref(self) -> str:
        return self.theme if self.theme in THEMES else "system"

    @property
    def text_pref(self) -> str:
        return self.text_size if self.text_size in TEXT_SIZES else "normal"

    @property
    def compact_pref(self) -> bool:
        return bool(self.compact)

    @property
    def time_pref(self) -> str:
        return self.time_display if self.time_display in TIME_MODES else "log"

    @property
    def must_change_pref(self) -> bool:
        return bool(self.must_change_password)

    @property
    def alert_in_app_pref(self) -> bool:
        return True if self.alert_in_app is None else bool(self.alert_in_app)

    @property
    def alert_email_pref(self) -> bool:
        return bool(self.alert_email)

    @property
    def alert_level_pref(self) -> str:
        return self.alert_level if self.alert_level in ALERT_LEVELS else "high"

    @property
    def page_pref(self) -> int:
        return self.page_size if self.page_size in PAGE_SIZES else 100

    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > utcnow())

    def register_failed_login(self, max_failures: int, lock_minutes: int) -> None:
        self.failed_logins = (self.failed_logins or 0) + 1
        if self.failed_logins >= max_failures:
            self.locked_until = utcnow() + timedelta(minutes=lock_minutes)
            self.failed_logins = 0

    def register_success(self) -> None:
        self.failed_logins = 0
        self.locked_until = None
        self.last_login = utcnow()


@login_manager.user_loader
def load_user(user_id: str):
    return db.session.get(User, int(user_id))


class LogUpload(db.Model):
    """One uploaded log file and a summary of its scan."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(80), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    uploaded_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    status = db.Column(db.String(20), nullable=False, default="pending")  # done / failed
    error = db.Column(db.String(300), nullable=True)

    total_entries = db.Column(db.Integer, default=0)
    skipped_lines = db.Column(db.Integer, default=0)
    unique_ips = db.Column(db.Integer, default=0)
    period_start = db.Column(db.String(40), nullable=True)
    period_end = db.Column(db.String(40), nullable=True)
    high_count = db.Column(db.Integer, default=0)
    medium_count = db.Column(db.Integer, default=0)
    low_count = db.Column(db.Integer, default=0)
    # Chart data for the dashboard in the next stage, stored as JSON text.
    summary_json = db.Column(db.Text, nullable=True)

    findings = db.relationship("StoredFinding", backref="upload", lazy=True,
                               cascade="all, delete-orphan")
    ip_risks = db.relationship("StoredIpRisk", backref="upload", lazy=True,
                               cascade="all, delete-orphan")
    alerts = db.relationship("Alert", backref="upload", lazy=True,
                             cascade="all, delete-orphan")

    @property
    def summary(self) -> dict:
        try:
            return json.loads(self.summary_json or "{}")
        except ValueError:
            return {}


class StoredIpRisk(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    upload_id = db.Column(db.Integer, db.ForeignKey("log_upload.id"), nullable=False, index=True)
    ip = db.Column(db.String(64), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    level = db.Column(db.String(10), nullable=False)
    request_count = db.Column(db.Integer, nullable=False)


class StoredFinding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    upload_id = db.Column(db.Integer, db.ForeignKey("log_upload.id"), nullable=False, index=True)
    ip = db.Column(db.String(64), nullable=False, index=True)
    rule_key = db.Column(db.String(40), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    count = db.Column(db.Integer, nullable=False)
    points = db.Column(db.Integer, nullable=False, default=0)
    first_seen = db.Column(db.String(40), nullable=True)
    last_seen = db.Column(db.String(40), nullable=True)
    mitre_id = db.Column(db.String(20), nullable=True)
    mitre_name = db.Column(db.String(120), nullable=True)
    tactic = db.Column(db.String(60), nullable=True)
    evidence_json = db.Column(db.Text, nullable=True)
    notes_json = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="open")  # open / confirmed / false_positive
    review_note = db.Column(db.String(300), nullable=True)
    reviewed_by_id = db.Column(db.Integer, nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)

    @property
    def evidence(self) -> list:
        return json.loads(self.evidence_json or "[]")

    @property
    def notes(self) -> list:
        return json.loads(self.notes_json or "[]")


class IpListEntry(db.Model):
    """An IP address a user has put on their whitelist or blocklist."""
    __table_args__ = (db.UniqueConstraint("user_id", "ip", "kind", name="uq_user_ip_kind"),)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    ip = db.Column(db.String(64), nullable=False)
    kind = db.Column(db.String(10), nullable=False)          # whitelist / blocklist
    note = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class CustomRuleRow(db.Model):
    """A detection rule built from safe conditions (never code or regex)."""
    __table_args__ = (db.UniqueConstraint("user_id", "name", name="uq_user_rule_name"),)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    severity = db.Column(db.String(10), nullable=False, default="Medium")
    kind = db.Column(db.String(10), nullable=False, default="match")   # match / threshold
    field = db.Column(db.String(20), nullable=True)
    operator = db.Column(db.String(20), nullable=True)
    value = db.Column(db.String(200), nullable=True)
    status = db.Column(db.Integer, nullable=True)
    threshold = db.Column(db.Integer, nullable=True)
    window = db.Column(db.Integer, nullable=True)
    path_contains = db.Column(db.String(200), nullable=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    def to_rule_dict(self) -> dict:
        return {"name": self.name, "severity": self.severity, "type": self.kind,
                "field": self.field, "operator": self.operator, "value": self.value,
                "status": self.status, "threshold": self.threshold,
                "window": self.window, "path_contains": self.path_contains}

    def describe(self) -> str:
        if self.kind == "match":
            return f"{self.field} {self.operator.replace('_', ' ')} \"{self.value}\""
        text = f"{self.threshold}+ responses with status {self.status} within {self.window}s"
        if self.path_contains:
            text += f" (path contains \"{self.path_contains}\")"
        return text


class Alert(db.Model):
    """A notification for one person: a scan found High (or Medium) risk IPs."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    upload_id = db.Column(db.Integer, db.ForeignKey("log_upload.id"), nullable=False, index=True)
    level = db.Column(db.String(10), nullable=False)          # "High" or "Medium"
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    is_read = db.Column(db.Boolean, nullable=False, default=False)
