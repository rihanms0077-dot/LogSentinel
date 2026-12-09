"""Stage 6 tests: shared workspace, admin-only changes, admin-created accounts."""

import os
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_app
from app.extensions import db
from app.models import CustomRuleRow, IpListEntry, LogUpload, StoredFinding, User

PASSWORD = test_app.PASSWORD
TEMP = "Temp12345pw"


class ClosedSignUpTests(test_app.AppTestCase):
    registration_open = False          # the real default

    def test_first_person_can_register_then_sign_up_closes(self):
        self.register(self.client, "alice")
        with self.app.app_context():
            self.assertEqual(User.query.one().role, "admin")
        other = self.app.test_client()
        page = self.register(other, "mallory")
        self.assertIn(b"Sign-up is closed", page.data)
        self.assertEqual(other.post("/register", data={
            "username": "mallory", "email": "m@example.com",
            "password": PASSWORD, "confirm": PASSWORD}).status_code, 302)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 1)

    def test_register_link_hidden_once_closed(self):
        self.register(self.client, "alice")
        self.assertNotIn(b'href="/register"', self.app.test_client().get("/login").data)


class AdminCreatesAccountTests(test_app.AppTestCase):
    registration_open = False

    def create(self, admin, name="dana", role="analyst", password=TEMP, email=None):
        return admin.post("/admin/users/create", data={
            "username": name, "email": email or f"{name}@example.com",
            "password": password, "role": role}, follow_redirects=True)

    def admin(self):
        client = self.app.test_client()
        self.register(client, "alice")
        self.login(client, "alice")
        return client

    def test_created_analyst_must_change_password_first(self):
        admin = self.admin()
        self.assertIn(b"created as analyst", self.create(admin).data)
        dana = self.app.test_client()
        self.login(dana, "dana", TEMP)
        with self.app.app_context():
            self.assertEqual(User.query.filter_by(username="dana").one().role, "analyst")
        # every normal page bounces to Settings until the password is changed
        response = dana.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/settings", response.headers["Location"])
        self.assertEqual(dana.get("/settings/").status_code, 200)
        self.assertEqual(dana.get("/static/style.css").status_code, 200)
        dana.post("/settings/password", data={"current_password": TEMP,
                  "new_password": "Brand9NewPass", "confirm_password": "Brand9NewPass"})
        self.assertEqual(dana.get("/").status_code, 200)
        with self.app.app_context():
            self.assertFalse(User.query.filter_by(username="dana").one().must_change_password)

    def test_bad_input_is_rejected(self):
        admin = self.admin()
        for kwargs in ({"name": "a"}, {"name": "has space"}, {"password": "short1"},
                       {"role": "root"}, {"email": "not-an-email"}):
            self.create(admin, **kwargs)
        self.create(admin, name="dana")
        self.create(admin, name="dana", email="other@example.com")     # duplicate username
        self.create(admin, name="erin", email="dana@example.com")      # duplicate email
        with self.app.app_context():
            self.assertEqual(User.query.count(), 2)                    # alice + dana only

    def test_analyst_cannot_create_or_reset_accounts(self):
        admin = self.admin()
        self.create(admin)
        dana = self.app.test_client()
        self.login(dana, "dana", TEMP)
        dana.post("/settings/password", data={"current_password": TEMP,
                  "new_password": "Brand9NewPass", "confirm_password": "Brand9NewPass"})
        self.assertEqual(self.create(dana, name="erin").status_code, 403)
        with self.app.app_context():
            alice_id = User.query.filter_by(username="alice").one().id
        self.assertEqual(dana.post(f"/admin/users/{alice_id}/reset-password",
                                   data={"password": TEMP}).status_code, 403)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 2)
            self.assertTrue(User.query.filter_by(username="alice").one().check_password(PASSWORD))

    def test_admin_reset_password_forces_change(self):
        admin = self.admin()
        self.create(admin)
        with self.app.app_context():
            dana_id = User.query.filter_by(username="dana").one().id
        admin.post(f"/admin/users/{dana_id}/reset-password", data={"password": "weak"})
        with self.app.app_context():
            self.assertTrue(db.session.get(User, dana_id).check_password(TEMP))     # weak one refused
        admin.post(f"/admin/users/{dana_id}/reset-password", data={"password": "Reset77Passw"})
        with self.app.app_context():
            user = db.session.get(User, dana_id)
            self.assertTrue(user.check_password("Reset77Passw"))
            self.assertTrue(user.must_change_password)


class PermissionMatrixTests(test_app.AppTestCase):
    """Analysts can look and review; only the admin can change anything else."""

    def setUp(self):
        super().setUp()
        self.admin = self.new_client("alice")
        self.analyst = self.new_client("carol")
        self.location = self.upload(self.admin, self.sample_bytes()).headers["Location"]
        self.upload_id = int(self.location.rstrip("/").split("/")[-1])

    def test_analyst_changes_are_refused(self):
        attempts = [
            ("post", "/upload"), ("post", f"{self.location}/delete"),
            ("post", f"{self.location}/rescan"),
            ("post", "/lists"), ("post", "/rules"),
            ("post", "/settings/delete-uploads"),
            ("post", "/admin/users/create"), ("get", "/admin/users"),
        ]
        for method, url in attempts:
            self.assertEqual(getattr(self.analyst, method)(url).status_code, 403, url)

    def test_analyst_can_look_at_everything(self):
        for url in ("/", self.location, f"{self.location}/dashboard", f"{self.location}/incidents",
                    f"{self.location}/requests", f"{self.location}/report.pdf",
                    f"{self.location}/findings.csv", "/lists", "/rules", "/settings/"):
            self.assertEqual(self.analyst.get(url).status_code, 200, url)

    def test_analyst_pages_hide_admin_buttons(self):
        page = self.analyst.get(self.location).data
        self.assertNotIn(b"/rescan", page)
        self.assertNotIn(b"/delete", page)
        self.assertNotIn(b"New scan", self.analyst.get("/").data)
        self.assertNotIn(b"delete-uploads", self.analyst.get("/settings/").data)
        self.assertNotIn(b'name="severity"', self.analyst.get("/rules").data)   # no rule form
        self.assertIn(b"/rescan", self.admin.get(self.location).data)

    def test_analyst_review_works_and_quick_list_is_admin_only(self):
        with self.app.app_context():
            fid = StoredFinding.query.filter_by(ip="203.0.113.7", rule_key="brute_force").first().id
        self.assertEqual(self.analyst.post(f"/findings/{fid}/review",
                         data={"status": "false_positive", "note": "test box"}).status_code, 302)
        self.assertEqual(self.analyst.post(f"/findings/{fid}/iplist",
                         data={"kind": "blocklist"}).status_code, 403)
        with self.app.app_context():
            self.assertEqual(db.session.get(StoredFinding, fid).status, "false_positive")
            self.assertEqual(IpListEntry.query.count(), 0)

    def test_scan_uses_the_shared_blocklist_and_rules(self):
        self.admin.post("/lists", data={"ip": "192.0.2.200", "kind": "blocklist", "note": ""})
        self.admin.post("/rules", data={"name": "About page", "severity": "Medium", "kind": "match",
                        "field": "path", "operator": "contains", "value": "/about",
                        "status": "", "threshold": "", "window": "", "path_contains": ""})
        self.admin.post(f"{self.location}/rescan")
        with self.app.app_context():
            self.assertTrue(StoredFinding.query.filter_by(ip="192.0.2.200").count() >= 1)
            self.assertTrue(StoredFinding.query.filter_by(rule_key="custom").count() >= 1)

    def test_duplicate_file_is_refused_workspace_wide(self):
        second = self.new_client("bob", role="admin")
        response = self.upload(second, self.sample_bytes(), "again.log")
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 1)
        self.assertIn(response.status_code, (200, 302))


class DeleteFromListTests(test_app.AppTestCase):
    def test_admin_deletes_from_the_uploads_list_with_a_confirm_prompt(self):
        admin = self.new_client("alice")
        analyst = self.new_client("carol")
        location = self.upload(admin, self.sample_bytes()).headers["Location"]
        upload_id = location.rstrip("/").split("/")[-1]
        page = admin.get("/").data
        self.assertIn(f"/uploads/{upload_id}/delete".encode(), page)
        self.assertIn(b'data-confirm="Delete access.log', page)
        self.assertIn(b"confirm.js", page)
        self.assertNotIn(b"/delete", analyst.get("/").data)          # analysts get no button
        self.assertEqual(admin.get("/static/confirm.js").status_code, 200)
        response = admin.post(f"/uploads/{upload_id}/delete", follow_redirects=True)
        self.assertIn(b"access.log and its results were deleted", response.data)
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 0)


class DemoDataTests(test_app.AppTestCase):
    def test_admin_loads_demo_once_and_analyst_cannot(self):
        admin = self.new_client("alice")
        analyst = self.new_client("carol")
        self.assertIn(b"load demo data", admin.get("/").data.lower())
        self.assertEqual(analyst.post("/demo").status_code, 403)
        response = admin.post("/demo", follow_redirects=True)
        self.assertIn(b"Demo data loaded", response.data)
        with self.app.app_context():
            up = LogUpload.query.one()
            self.assertEqual((up.original_name, up.status), ("demo_access.log", "done"))
            self.assertGreater(up.high_count, 0)
        again = admin.post("/demo", follow_redirects=True)
        self.assertIn(b"already loaded", again.data)
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 1)

    def test_missing_demo_file_is_handled(self):
        admin = self.new_client("alice")
        with unittest.mock.patch("os.path.isfile", return_value=False):
            response = admin.post("/demo", follow_redirects=True)
        self.assertIn(b"was not found", response.data)


if __name__ == "__main__":
    unittest.main()
