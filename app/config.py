"""Settings for the web app. Secrets come from the environment, never from code."""

import os
import secrets

try:                                    # read a local .env file if there is one
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))
except ImportError:                     # python-dotenv missing: real environment only
    pass

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")


def _secret_key() -> str:
    """Use SECRET_KEY from the environment; otherwise make one and keep it in
    instance/secret.key so logins survive a restart (local use only)."""
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, "secret.key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(key)
    return key


def _database_url() -> str:
    url = os.environ.get("DATABASE_URL")
    if url:
        # Some hosts still hand out the old "postgres://" prefix.
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://"):]
        return url
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    return "sqlite:///" + os.path.join(INSTANCE_DIR, "logsentinel.db").replace("\\", "/")


class Config:
    SECRET_KEY = _secret_key()
    SQLALCHEMY_DATABASE_URI = _database_url()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", os.path.join(BASE_DIR, "uploads"))
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024          # 20 MB per upload
    ALLOWED_EXTENSIONS = {"log", "txt"}
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    MAX_FAILED_LOGINS = 5                           # then the account locks ...
    LOCK_MINUTES = 5                                # ... for this long
    # Email alerts (optional). For Gmail use an "app password", never your real one.
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
    MAIL_PORT = int(os.environ.get("MAIL_PORT", "587") or 587)
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_FROM = os.environ.get("MAIL_FROM", "")      # defaults to MAIL_USERNAME
    APP_BASE_URL = os.environ.get("APP_BASE_URL", "")  # used for links inside emails
    RATELIMIT_ENABLED = os.environ.get("RATELIMIT_ENABLED", "1") != "0"
    TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"   # set to 1 on a host behind a proxy
    REGISTRATION_OPEN = os.environ.get("REGISTRATION_OPEN", "0") == "1"   # off: admins create accounts
