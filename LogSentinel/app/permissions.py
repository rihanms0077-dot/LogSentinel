"""Who may change things.

Shared workspace: every signed-in user can VIEW all logs and findings and can
REVIEW findings. Only administrators can upload, delete, re-scan, manage the
IP lists and custom rules, and manage accounts.
"""

from functools import wraps

from flask import abort
from flask_login import current_user, login_required


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapper
