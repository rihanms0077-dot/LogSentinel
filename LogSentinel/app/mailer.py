"""Sending email alerts. Optional: with no MAIL_* settings nothing is sent."""

import logging
import re
import smtplib
import threading
from email.message import EmailMessage

log = logging.getLogger("logsentinel.mail")


def mail_configured(config) -> bool:
    return bool(config.get("MAIL_USERNAME") and config.get("MAIL_PASSWORD"))


def clean_header(text: str, limit: int = 150) -> str:
    """One line only: file names come from users, so strip anything that could
    start a new email header."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text or "").strip()[:limit]


def send_message(config, to: str, subject: str, body: str) -> None:
    """Send one email through the configured SMTP server. Raises on failure."""
    sender = config.get("MAIL_FROM") or config["MAIL_USERNAME"]
    msg = EmailMessage()
    msg["From"] = clean_header(sender)
    msg["To"] = clean_header(to)
    msg["Subject"] = clean_header(subject)
    msg.set_content(body)
    with smtplib.SMTP(config["MAIL_SERVER"], config["MAIL_PORT"], timeout=10) as server:
        server.starttls()
        server.login(config["MAIL_USERNAME"], config["MAIL_PASSWORD"])
        server.send_message(msg)


def _send_all(config, messages) -> None:
    for to, subject, body in messages:
        try:
            send_message(config, to, subject, body)
        except Exception as exc:               # never let a mail problem break a scan
            log.warning("Alert email to %s failed: %s", to, type(exc).__name__)


def deliver(app, messages) -> None:
    """Send alert emails without making the person wait for the mail server."""
    if not messages or not mail_configured(app.config):
        return
    config = dict(app.config)
    if app.config.get("MAIL_SYNC"):            # tests send straight away
        _send_all(config, messages)
    else:
        threading.Thread(target=_send_all, args=(config, messages), daemon=True).start()
