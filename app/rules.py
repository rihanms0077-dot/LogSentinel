"""Your IP whitelist / blocklist and custom detection rules."""

import ipaddress

from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from sentinel import validate_custom_rule

from .extensions import db
from .forms import IpListForm, RuleForm
from .models import CustomRuleRow, IpListEntry

bp = Blueprint("rules", __name__)

MAX_LIST_ENTRIES = 500
MAX_RULES = 50


def _mine(model, row_id):
    row = db.session.get(model, row_id)
    if row is None or row.user_id != current_user.id:
        abort(404)
    return row


@bp.route("/lists", methods=["GET", "POST"])
@login_required
def lists():
    form = IpListForm()
    if form.validate_on_submit():
        try:
            ip = str(ipaddress.ip_address(form.ip.data.strip()))
        except ValueError:
            form.ip.errors.append("That is not a valid IPv4 or IPv6 address.")
        else:
            if IpListEntry.query.filter_by(user_id=current_user.id).count() >= MAX_LIST_ENTRIES:
                form.ip.errors.append("Your lists are full. Remove some entries first.")
            elif IpListEntry.query.filter_by(user_id=current_user.id, ip=ip,
                                             kind=form.kind.data).first():
                form.ip.errors.append("That IP is already on this list.")
            else:
                db.session.add(IpListEntry(user_id=current_user.id, ip=ip,
                                           kind=form.kind.data,
                                           note=(form.note.data or "").strip() or None))
                db.session.commit()
                flash(f"{ip} added. Re-scan your files to apply it.", "success")
                return redirect(url_for("rules.lists"))
    entries = (IpListEntry.query.filter_by(user_id=current_user.id)
               .order_by(IpListEntry.kind, IpListEntry.ip).all())
    return render_template("lists.html", form=form, entries=entries)


@bp.route("/lists/<int:entry_id>/delete", methods=["POST"])
@login_required
def delete_entry(entry_id):
    entry = _mine(IpListEntry, entry_id)
    db.session.delete(entry)
    db.session.commit()
    flash("Removed. Re-scan your files to apply the change.", "info")
    return redirect(url_for("rules.lists"))


@bp.route("/rules", methods=["GET", "POST"])
@login_required
def custom_rules():
    form = RuleForm()
    if form.validate_on_submit():
        raw = {"name": form.name.data, "severity": form.severity.data,
               "type": form.kind.data, "field": form.field.data,
               "operator": form.operator.data, "value": form.value.data,
               "status": form.status.data, "threshold": form.threshold.data,
               "window": form.window.data, "path_contains": form.path_contains.data}
        try:
            validate_custom_rule(raw)              # the engine decides what is allowed
        except ValueError as exc:
            form.name.errors.append(str(exc))
        else:
            name = raw["name"].strip()
            if CustomRuleRow.query.filter_by(user_id=current_user.id).count() >= MAX_RULES:
                form.name.errors.append(f"You can have at most {MAX_RULES} rules.")
            elif CustomRuleRow.query.filter_by(user_id=current_user.id, name=name).first():
                form.name.errors.append("You already have a rule with that name.")
            else:
                is_match = raw["type"] == "match"
                db.session.add(CustomRuleRow(
                    user_id=current_user.id, name=name, severity=raw["severity"],
                    kind=raw["type"],
                    field=raw["field"] if is_match else None,
                    operator=raw["operator"] if is_match else None,
                    value=raw["value"].strip() if is_match else None,
                    status=None if is_match else int(raw["status"]),
                    threshold=None if is_match else int(raw["threshold"]),
                    window=None if is_match else int(raw["window"]),
                    path_contains=None if is_match else (raw["path_contains"] or "").strip() or None,
                ))
                db.session.commit()
                flash("Rule added. Re-scan your files to apply it.", "success")
                return redirect(url_for("rules.custom_rules"))
    rows = CustomRuleRow.query.filter_by(user_id=current_user.id).order_by(CustomRuleRow.name).all()
    return render_template("rules.html", form=form, rules=rows)


@bp.route("/rules/<int:rule_id>/toggle", methods=["POST"])
@login_required
def toggle_rule(rule_id):
    rule = _mine(CustomRuleRow, rule_id)
    rule.enabled = not rule.enabled
    db.session.commit()
    flash(f"Rule '{rule.name}' is now {'on' if rule.enabled else 'off'}.", "success")
    return redirect(url_for("rules.custom_rules"))


@bp.route("/rules/<int:rule_id>/delete", methods=["POST"])
@login_required
def delete_rule(rule_id):
    rule = _mine(CustomRuleRow, rule_id)
    db.session.delete(rule)
    db.session.commit()
    flash("Rule deleted.", "info")
    return redirect(url_for("rules.custom_rules"))
