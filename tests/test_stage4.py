"""Stage 4 tests: incidents, review, IP lists, custom rules, rescan, theme, migration."""

import os
import sqlite3
import tempfile
import unittest

import test_app                      # same folder; reuse its helpers
from app import create_app
from app.extensions import db
from app.incidents import build_incidents
from app.models import CustomRuleRow, IpListEntry, StoredFinding


class FakeFinding:
    def __init__(self, ip, key, name, first, last, count, points, status="open", notes=()):
        self.ip, self.rule_key, self.name = ip, key, name
        self.first_seen, self.last_seen, self.count = first, last, count
        self.points, self.status, self.notes = points, status, list(notes)


class IncidentLogicTests(unittest.TestCase):
    def test_stages_are_ordered_by_time(self):
        items = [
            FakeFinding("1.1.1.1", "sql_injection", "SQL injection attempt",
                        "2026-11-26T10:30:00+05:30", "2026-11-26T10:31:00+05:30", 5, 40),
            FakeFinding("1.1.1.1", "scanner", "Automated vulnerability scanner",
                        "2026-11-26T10:00:00+05:30", "2026-11-26T10:05:00+05:30", 50, 20),
        ]
        inc = build_incidents(items)[0]
        self.assertEqual(inc["phases"], ["Reconnaissance", "Exploitation attempt"])
        self.assertTrue(inc["multi_stage"])
        self.assertEqual(inc["score"], 60)
        self.assertEqual(inc["level"], "High")

    def test_false_positives_leave_the_score(self):
        items = [
            FakeFinding("2.2.2.2", "scanner", "Scanner", "2026-11-26T10:00:00+05:30",
                        "2026-11-26T10:01:00+05:30", 5, 20),
            FakeFinding("2.2.2.2", "brute_force", "Brute", "2026-11-26T10:02:00+05:30",
                        "2026-11-26T10:03:00+05:30", 5, 40, status="false_positive"),
        ]
        inc = build_incidents(items)[0]
        self.assertEqual(inc["score"], 20)
        self.assertEqual(len(inc["timeline"]), 1)
        self.assertEqual(len(inc["dismissed"]), 1)
        self.assertFalse(inc["multi_stage"])

    def test_all_dismissed_is_dismissed_and_sorted_last(self):
        items = [
            FakeFinding("3.3.3.3", "xss", "XSS", "2026-11-26T10:00:00+05:30",
                        "2026-11-26T10:01:00+05:30", 2, 25, status="false_positive"),
            FakeFinding("4.4.4.4", "scanner", "Scanner", "2026-11-26T11:00:00+05:30",
                        "2026-11-26T11:01:00+05:30", 2, 20),
        ]
        result = build_incidents(items)
        self.assertEqual([i["ip"] for i in result], ["4.4.4.4", "3.3.3.3"])
        self.assertEqual(result[1]["level"], "Dismissed")

    def test_possible_compromise_flag(self):
        items = [FakeFinding("5.5.5.5", "brute_force", "Brute", "2026-11-26T10:00:00+05:30",
                             "2026-11-26T10:01:00+05:30", 30, 40,
                             notes=["This may be a successful login."])]
        self.assertTrue(build_incidents(items)[0]["possible_compromise"])


class Stage4Base(test_app.AppTestCase):
    def scanned(self, client, content=None):
        response = self.upload(client, content or self.sample_bytes())
        return response.headers["Location"]

    def finding_id(self, ip, key):
        with self.app.app_context():
            return StoredFinding.query.filter_by(ip=ip, rule_key=key).first().id

    def user_id(self, name):
        from app.models import User
        with self.app.app_context():
            return User.query.filter_by(username=name).one().id


class IncidentPageTests(Stage4Base):
    def test_mixed_attacker_is_one_multi_stage_incident(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        page = client.get(location + "/incidents")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"203.0.113.150", page.data)
        self.assertIn(b"Multi-stage attack", page.data)
        self.assertIn(b"Credential attack", page.data)

    def test_incidents_need_sign_in_but_analysts_can_view(self):
        admin = self.new_client("alice")
        carol = self.new_client("carol")
        location = self.scanned(admin)
        self.assertEqual(carol.get(location + "/incidents").status_code, 200)
        self.assertEqual(self.app.test_client().get(location + "/incidents").status_code, 302)


class ReviewTests(Stage4Base):
    def test_mark_false_positive_with_note(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        fid = self.finding_id("192.0.2.88", "sensitive_probe")
        client.post(f"/findings/{fid}/review",
                    data={"status": "false_positive", "note": "our own scanner"})
        with self.app.app_context():
            f = db.session.get(StoredFinding, fid)
            self.assertEqual(f.status, "false_positive")
            self.assertEqual(f.review_note, "our own scanner")
            self.assertIsNotNone(f.reviewed_at)
        page = client.get(location).data
        self.assertIn(b"our own scanner", page)
        inc = client.get(location + "/incidents").data
        self.assertIn(b"Dismissed as false positive", inc)

    def test_invalid_status_is_rejected(self):
        client = self.new_client("alice")
        self.scanned(client)
        fid = self.finding_id("192.0.2.88", "sensitive_probe")
        client.post(f"/findings/{fid}/review", data={"status": "hacked", "note": ""})
        with self.app.app_context():
            self.assertEqual(db.session.get(StoredFinding, fid).status, "open")

    def test_analyst_can_review_a_finding_the_admin_uploaded(self):
        admin = self.new_client("alice")
        carol = self.new_client("carol")
        self.scanned(admin)
        fid = self.finding_id("192.0.2.88", "sensitive_probe")
        response = carol.post(f"/findings/{fid}/review",
                              data={"status": "confirmed", "note": "checked"})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            finding = db.session.get(StoredFinding, fid)
            self.assertEqual((finding.status, finding.review_note), ("confirmed", "checked"))
            from app.models import User
            self.assertEqual(finding.reviewed_by_id, User.query.filter_by(username="carol").one().id)

    def test_note_is_escaped(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        fid = self.finding_id("192.0.2.88", "sensitive_probe")
        client.post(f"/findings/{fid}/review",
                    data={"status": "confirmed", "note": "<script>alert(1)</script>"})
        page = client.get(location).data
        self.assertNotIn(b"<script>alert(1)</script>", page)


class IpListTests(Stage4Base):
    def test_whitelist_hides_ip_after_rescan(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        self.assertIsNotNone(self.finding_id("203.0.113.7", "brute_force"))
        client.post("/lists", data={"ip": "203.0.113.7", "kind": "whitelist", "note": ""})
        client.post(location + "/rescan")
        with self.app.app_context():
            self.assertEqual(StoredFinding.query.filter_by(ip="203.0.113.7").count(), 0)
            self.assertGreater(StoredFinding.query.filter_by(ip="203.0.113.99").count(), 0)

    def test_blocklist_flags_quiet_ip(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        client.post("/lists", data={"ip": "192.0.2.200", "kind": "blocklist", "note": ""})
        client.post(location + "/rescan")
        self.assertIsNotNone(self.finding_id("192.0.2.200", "blocked_ip"))

    def test_new_upload_uses_lists_automatically(self):
        client = self.new_client("alice")
        client.post("/lists", data={"ip": "203.0.113.7", "kind": "whitelist", "note": ""})
        self.scanned(client)
        with self.app.app_context():
            self.assertEqual(StoredFinding.query.filter_by(ip="203.0.113.7").count(), 0)

    def test_invalid_and_duplicate_ip_rejected(self):
        client = self.new_client("alice")
        for bad in ("not-an-ip", "999.1.1.1", "1.2.3", "'; DROP TABLE user;--"):
            client.post("/lists", data={"ip": bad, "kind": "whitelist", "note": ""})
        client.post("/lists", data={"ip": "10.0.0.1", "kind": "whitelist", "note": ""})
        client.post("/lists", data={"ip": "10.0.0.1", "kind": "whitelist", "note": ""})
        with self.app.app_context():
            self.assertEqual(IpListEntry.query.count(), 1)

    def test_lists_are_shared_but_only_admin_changes_them(self):
        admin = self.new_client("alice")
        carol = self.new_client("carol")
        admin.post("/lists", data={"ip": "10.0.0.5", "kind": "blocklist", "note": ""})
        self.assertIn(b"10.0.0.5", carol.get("/lists").data)          # analyst can see it
        with self.app.app_context():
            entry_id = IpListEntry.query.one().id
        self.assertEqual(carol.post(f"/lists/{entry_id}/delete").status_code, 403)
        self.assertEqual(carol.post("/lists", data={"ip": "10.0.0.6", "kind": "whitelist",
                                                    "note": ""}).status_code, 403)
        with self.app.app_context():
            self.assertEqual(IpListEntry.query.count(), 1)

    def test_quick_add_from_finding_and_delete(self):
        client = self.new_client("alice")
        self.scanned(client)
        fid = self.finding_id("203.0.113.7", "brute_force")
        client.post(f"/findings/{fid}/iplist", data={"kind": "blocklist"})
        with self.app.app_context():
            entry = IpListEntry.query.one()
            self.assertEqual((entry.ip, entry.kind), ("203.0.113.7", "blocklist"))
            entry_id = entry.id
        client.post(f"/lists/{entry_id}/delete")
        with self.app.app_context():
            self.assertEqual(IpListEntry.query.count(), 0)
        self.assertEqual(client.post(f"/findings/{fid}/iplist",
                                     data={"kind": "evil"}).status_code, 400)

    def test_rescan_keeps_reviews_and_only_admin_can_rescan(self):
        admin = self.new_client("alice")
        carol = self.new_client("carol")
        location = self.scanned(admin)
        fid = self.finding_id("203.0.113.99", "scanner")
        carol.post(f"/findings/{fid}/review", data={"status": "confirmed", "note": "yes"})
        self.assertEqual(carol.post(location + "/rescan").status_code, 403)
        admin.post(location + "/rescan")
        with self.app.app_context():
            f = StoredFinding.query.filter_by(ip="203.0.113.99", rule_key="scanner").one()
            self.assertEqual((f.status, f.review_note), ("confirmed", "yes"))


class CustomRuleTests(Stage4Base):
    RULE = {"name": "About page", "severity": "Medium", "kind": "match",
            "field": "path", "operator": "contains", "value": "/about",
            "status": "", "threshold": "", "window": "", "path_contains": ""}

    def test_match_rule_creates_findings_after_rescan(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        client.post("/rules", data=self.RULE)
        client.post(location + "/rescan")
        with self.app.app_context():
            custom = StoredFinding.query.filter_by(rule_key="custom").all()
            self.assertTrue(custom)
            self.assertEqual(custom[0].name, "About page")
        page = client.get(location).data
        self.assertIn(b"About page", page)

    def test_threshold_rule(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        rule = dict(self.RULE, name="Many 404s", kind="threshold", status="404",
                    threshold="20", window="120", value="")
        client.post("/rules", data=rule)
        client.post(location + "/rescan")
        with self.app.app_context():
            ips = {f.ip for f in StoredFinding.query.filter_by(name="Many 404s")}
            self.assertIn("203.0.113.99", ips)

    def test_invalid_rules_are_rejected(self):
        client = self.new_client("alice")
        bad = [
            dict(self.RULE, name=""),
            dict(self.RULE, value=""),
            dict(self.RULE, operator="regex"),
            dict(self.RULE, field="password"),
            dict(self.RULE, severity="Critical"),
            dict(self.RULE, kind="threshold", status="999", threshold="5", window="60"),
            dict(self.RULE, kind="threshold", status="404", threshold="1", window="60"),
            dict(self.RULE, kind="threshold", status="abc", threshold="5", window="60"),
            dict(self.RULE, kind="code"),
        ]
        for data in bad:
            client.post("/rules", data=data)
        with self.app.app_context():
            self.assertEqual(CustomRuleRow.query.count(), 0)

    def test_duplicate_name_toggle_delete_and_analyst_limits(self):
        admin = self.new_client("alice")
        carol = self.new_client("carol")
        admin.post("/rules", data=self.RULE)
        admin.post("/rules", data=self.RULE)
        with self.app.app_context():
            self.assertEqual(CustomRuleRow.query.count(), 1)
            rule_id = CustomRuleRow.query.one().id
        self.assertIn(b"About page", carol.get("/rules").data)         # analysts can read rules
        self.assertEqual(carol.post("/rules", data=dict(self.RULE, name="Other")).status_code, 403)
        self.assertEqual(carol.post(f"/rules/{rule_id}/toggle").status_code, 403)
        self.assertEqual(carol.post(f"/rules/{rule_id}/delete").status_code, 403)
        with self.app.app_context():
            self.assertEqual(CustomRuleRow.query.count(), 1)
            self.assertTrue(db.session.get(CustomRuleRow, rule_id).enabled)
        admin.post(f"/rules/{rule_id}/toggle")
        with self.app.app_context():
            self.assertFalse(db.session.get(CustomRuleRow, rule_id).enabled)
        admin.post(f"/rules/{rule_id}/delete")
        with self.app.app_context():
            self.assertEqual(CustomRuleRow.query.count(), 0)

    def test_disabled_rule_does_not_fire(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        client.post("/rules", data=self.RULE)
        with self.app.app_context():
            rule_id = CustomRuleRow.query.one().id
        client.post(f"/rules/{rule_id}/toggle")
        client.post(location + "/rescan")
        with self.app.app_context():
            self.assertEqual(StoredFinding.query.filter_by(rule_key="custom").count(), 0)

    def test_rule_text_is_escaped(self):
        client = self.new_client("alice")
        client.post("/rules", data=dict(self.RULE, value="<script>alert(1)</script>",
                                        name="<b>x</b>"))
        page = client.get("/rules").data
        self.assertNotIn(b"<script>alert(1)</script>", page)


class ThemeTests(Stage4Base):
    def test_theme_button_is_not_in_the_top_bar(self):
        client = self.new_client("alice")
        page = client.get("/").data
        self.assertNotIn(b"theme-toggle", page)
        self.assertIn(b"/settings/", page)
        self.assertEqual(client.get("/static/theme.js").status_code, 200)
        self.assertEqual(self.app.test_client().get("/login").status_code, 200)

    def test_dashboard_fix_anchors_match_chart_indexes(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        page = client.get(location + "/dashboard").data
        self.assertIn(b'id="fix-0"', page)
        self.assertIn(b'id="fix-6"', page)


class MigrationTests(unittest.TestCase):
    def test_old_database_gets_new_columns_and_keeps_data(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "old.db")
        con = sqlite3.connect(path)
        con.execute("""CREATE TABLE stored_finding (id INTEGER PRIMARY KEY, upload_id INTEGER,
            ip VARCHAR(64), rule_key VARCHAR(40), name VARCHAR(120), severity VARCHAR(10),
            count INTEGER, points INTEGER, first_seen VARCHAR(40), last_seen VARCHAR(40),
            mitre_id VARCHAR(20), mitre_name VARCHAR(120), tactic VARCHAR(60),
            evidence_json TEXT, notes_json TEXT, status VARCHAR(20) NOT NULL DEFAULT 'open')""")
        con.execute("INSERT INTO stored_finding (id, upload_id, ip, rule_key, name, severity,"
                    " count, points) VALUES (1, 1, '9.9.9.9', 'xss', 'XSS', 'Medium', 3, 25)")
        con.commit()
        con.close()
        app = create_app({"TESTING": True,
                          "SQLALCHEMY_DATABASE_URI": "sqlite:///" + path.replace("\\", "/"),
                          "UPLOAD_FOLDER": os.path.join(tmp, "up")})
        with app.app_context():
            cols = {c["name"] for c in db.inspect(db.engine).get_columns("stored_finding")}
            self.assertTrue({"review_note", "reviewed_by_id", "reviewed_at"} <= cols)
            self.assertEqual(db.session.get(StoredFinding, 1).ip, "9.9.9.9")
            self.assertIsNone(db.session.get(StoredFinding, 1).review_note)
            db.session.remove()
            db.engine.dispose()


if __name__ == "__main__":
    unittest.main()
