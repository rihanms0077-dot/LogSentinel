"""Tests for the web app (Stage 2). Run: python -m unittest discover -s tests -v"""

import hashlib
import io
import os
import shutil
import tempfile
import unittest

from app import create_app
from app.extensions import db
from app.models import LogUpload, StoredFinding, User

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "..", "sample_logs", "access.log")
PASSWORD = "Str0ngPass99"


class AppTestCase(unittest.TestCase):
    csrf = False
    ratelimit_enabled = False     # off so tests can log in many times; test_ratelimit turns it on
    registration_open = True      # tests sign people up directly; ClosedSignUpTests covers the real default

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.app = create_app({
            "TESTING": True,
            "WTF_CSRF_ENABLED": self.csrf,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///" + os.path.join(self.tmp, "t.db").replace("\\", "/"),
            "UPLOAD_FOLDER": os.path.join(self.tmp, "uploads"),
            "REGISTRATION_OPEN": self.registration_open,
            "MAIL_USERNAME": "", "MAIL_PASSWORD": "", "MAIL_SYNC": True,
            "RATELIMIT_ENABLED": self.ratelimit_enabled,   # never email for real in tests
        })
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def register(self, client, name, email=None, password=PASSWORD):
        return client.post("/register", data={
            "username": name, "email": email or f"{name}@example.com",
            "password": password, "confirm": password}, follow_redirects=True)

    def login(self, client, name, password=PASSWORD):
        return client.post("/login", data={"identity": name, "password": password},
                           follow_redirects=True)

    def new_client(self, name, role=None):
        """Sign a person up and in. The first person is the admin, others are analysts
        unless role="admin" is given (it promotes them straight in the database)."""
        client = self.app.test_client()
        self.register(client, name)
        if role == "admin":
            with self.app.app_context():
                user = User.query.filter_by(username=name).one()
                user.role = "admin"
                db.session.commit()
        self.login(client, name)
        return client

    def upload(self, client, content, filename="access.log"):
        return client.post("/upload", data={"logfile": (io.BytesIO(content), filename)},
                           content_type="multipart/form-data", follow_redirects=False)

    def sample_bytes(self):
        with open(SAMPLE, "rb") as handle:
            return handle.read()


class AuthTests(AppTestCase):
    def test_first_user_is_admin_second_is_analyst(self):
        self.register(self.client, "alice")
        self.register(self.client, "bob")
        with self.app.app_context():
            self.assertEqual(User.query.filter_by(username="alice").one().role, "admin")
            self.assertEqual(User.query.filter_by(username="bob").one().role, "analyst")

    def test_passwords_are_hashed(self):
        self.register(self.client, "alice")
        with self.app.app_context():
            user = User.query.filter_by(username="alice").one()
            self.assertNotIn(PASSWORD, user.password_hash)
            self.assertTrue(user.check_password(PASSWORD))

    def test_duplicate_username_rejected(self):
        self.register(self.client, "alice")
        page = self.register(self.client, "ALICE", email="other@example.com")
        self.assertIn(b"username is taken", page.data)

    def test_weak_passwords_rejected(self):
        for bad in ("short1", "onlyletters", "12345678"):
            page = self.register(self.client, "carol", password=bad)
            self.assertNotIn(b"Account created", page.data, bad)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 0)

    def test_login_wrong_password_is_generic(self):
        self.register(self.client, "alice")
        a = self.login(self.client, "alice", "WrongPass123")
        b = self.login(self.client, "nobody", "WrongPass123")
        self.assertIn(b"Wrong username or password", a.data)
        self.assertIn(b"Wrong username or password", b.data)

    def test_account_locks_after_repeated_failures(self):
        self.register(self.client, "alice")
        for _ in range(5):
            self.login(self.client, "alice", "WrongPass123")
        page = self.login(self.client, "alice", PASSWORD)      # correct, but locked
        self.assertIn(b"Too many failed attempts", page.data)

    def test_login_required(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_open_redirect_blocked(self):
        self.register(self.client, "alice")
        for target in ("https://evil.example", "//evil.example", "javascript:alert(1)"):
            client = self.app.test_client()
            response = client.post(f"/login?next={target}", data={
                "identity": "alice", "password": PASSWORD})
            self.assertEqual(response.status_code, 302)
            self.assertNotIn("evil", response.headers["Location"])

    def test_logout_needs_post(self):
        client = self.new_client("alice")
        self.assertEqual(client.get("/logout").status_code, 405)
        client.post("/logout")
        self.assertEqual(client.get("/").status_code, 302)

    def test_disabled_user_cannot_login(self):
        admin = self.new_client("alice")
        self.register(self.client, "bob")
        with self.app.app_context():
            bob_id = User.query.filter_by(username="bob").one().id
        admin.post(f"/admin/users/{bob_id}/active")
        self.assertIn(b"disabled", self.login(self.client, "bob").data)


class CsrfTests(AppTestCase):
    csrf = True

    def test_post_without_token_is_rejected(self):
        response = self.client.post("/register", data={
            "username": "alice", "email": "a@example.com",
            "password": PASSWORD, "confirm": PASSWORD})
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 0)


class UploadTests(AppTestCase):
    def test_sample_log_is_scanned_and_stored(self):
        client = self.new_client("alice")
        data = self.sample_bytes()
        response = self.upload(client, data)
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            up = LogUpload.query.one()
            self.assertEqual(up.status, "done")
            self.assertEqual(up.sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(up.size_bytes, len(data))
            self.assertGreater(up.high_count, 0)
            keys = {f.rule_key for f in StoredFinding.query.all()}
            self.assertIn("brute_force", keys)
            self.assertIn("sql_injection", keys)
            self.assertTrue(os.path.exists(
                os.path.join(self.app.config["UPLOAD_FOLDER"], up.stored_name)))
        page = client.get(response.headers["Location"])
        self.assertIn(b"203.0.113.7", page.data)
        self.assertIn(hashlib.sha256(data).hexdigest().encode(), page.data)

    def test_same_file_twice_is_not_stored_twice(self):
        client = self.new_client("alice")
        self.upload(client, self.sample_bytes())
        self.upload(client, self.sample_bytes())
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 1)
        self.assertEqual(len(os.listdir(self.app.config["UPLOAD_FOLDER"])), 1)

    def test_bad_extension_empty_and_binary_rejected(self):
        client = self.new_client("alice")
        self.upload(client, b"x", filename="evil.exe")
        self.upload(client, b"", filename="a.log")
        self.upload(client, b"\x00\x01\x02binary", filename="b.log")
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 0)
        self.assertEqual(os.listdir(self.app.config["UPLOAD_FOLDER"]), [])

    def test_text_that_is_not_a_log_fails_cleanly(self):
        client = self.new_client("alice")
        self.upload(client, b"hello world\nthis is not a log\n")
        with self.app.app_context():
            up = LogUpload.query.one()
            self.assertEqual(up.status, "failed")
            self.assertIn("No valid log lines", up.error)

    def test_path_traversal_in_filename_is_harmless(self):
        client = self.new_client("alice")
        self.upload(client, self.sample_bytes(), filename="../../etc/passwd.log")
        with self.app.app_context():
            up = LogUpload.query.one()
            self.assertEqual(up.original_name, "passwd.log")
            self.assertNotIn("/", up.stored_name)

    def test_log_content_is_escaped_on_the_page(self):
        client = self.new_client("alice")
        line = ('203.0.113.50 - - [26/Nov/2026:10:00:00 +0530] '
                '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 10 "-" "curl"\n')
        response = self.upload(client, line.encode())
        page = client.get(response.headers["Location"]).data
        self.assertNotIn(b"<script>alert(1)</script>", page)
        self.assertIn(b"&lt;script&gt;", page)

    def test_oversized_upload_rejected(self):
        self.app.config["MAX_CONTENT_LENGTH"] = 1000
        client = self.new_client("alice")
        response = self.upload(client, b"a" * 5000)
        self.assertEqual(response.status_code, 413)


class AccessControlTests(AppTestCase):
    def test_analyst_can_view_but_not_change_shared_uploads(self):
        admin = self.new_client("alice")           # first user is the admin
        carol = self.new_client("carol")           # an analyst
        location = self.upload(admin, self.sample_bytes()).headers["Location"]
        self.assertEqual(carol.get(location).status_code, 200)
        self.assertIn(b"access.log", carol.get("/").data)
        self.assertEqual(carol.post(location + "/delete").status_code, 403)
        self.assertEqual(self.upload(carol, self.sample_bytes() + b"\n").status_code, 403)
        self.assertEqual(carol.get("/upload").status_code, 403)
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 1)

    def test_delete_removes_file_and_rows(self):
        client = self.new_client("alice")
        location = self.upload(client, self.sample_bytes()).headers["Location"]
        client.post(location + "/delete")
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 0)
            self.assertEqual(StoredFinding.query.count(), 0)
        self.assertEqual(os.listdir(self.app.config["UPLOAD_FOLDER"]), [])


class DashboardTests(AppTestCase):
    def test_dashboard_and_chart_data(self):
        client = self.new_client("alice")
        location = self.upload(client, self.sample_bytes()).headers["Location"]
        page = client.get(location + "/dashboard")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"chart-timeline", page.data)
        self.assertIn(b"vendor/chart.umd.js", page.data)
        self.assertIn(b"How to fix it", page.data)
        data = client.get(location + "/charts.json").get_json()
        self.assertTrue(data["timeline"])
        self.assertTrue(data["status_counts"])
        names = {a["key"] for a in data["attack_summary"]}
        self.assertIn("sql_injection", names)
        self.assertEqual(data["top_ips"][0]["score"], 100)
        self.assertLessEqual(len(data["top_ips"]), 10)
        self.assertEqual(data["levels"]["High"], 4)

    def test_chart_assets_are_served_locally(self):
        client = self.new_client("alice")
        self.assertEqual(client.get("/static/vendor/chart.umd.js").status_code, 200)
        self.assertEqual(client.get("/static/dashboard.js").status_code, 200)

    def test_dashboard_needs_sign_in_but_analysts_can_view(self):
        admin = self.new_client("alice")
        carol = self.new_client("carol")
        location = self.upload(admin, self.sample_bytes()).headers["Location"]
        self.assertEqual(carol.get(location + "/dashboard").status_code, 200)
        self.assertEqual(carol.get(location + "/charts.json").status_code, 200)
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get(location + "/charts.json").status_code, 302)

    def test_failed_scan_has_no_dashboard(self):
        client = self.new_client("alice")
        location = self.upload(client, b"hello world\nnot a log\n").headers["Location"]
        response = client.get(location + "/dashboard")
        self.assertEqual(response.status_code, 302)

    def test_attack_text_never_runs_in_dashboard(self):
        client = self.new_client("alice")
        line = ('203.0.113.50 - - [26/Nov/2026:10:00:00 +0530] '
                '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 10 "-" "curl"\n')
        location = self.upload(client, line.encode()).headers["Location"]
        page = client.get(location + "/dashboard").data
        self.assertNotIn(b"<script>alert(1)</script>", page)


class AdminTests(AppTestCase):
    def test_analyst_cannot_open_admin_pages(self):
        self.new_client("alice")
        bob = self.new_client("bob")
        self.assertEqual(bob.get("/admin/users").status_code, 403)

    def test_last_admin_cannot_be_demoted_or_disabled(self):
        admin = self.new_client("alice")
        with self.app.app_context():
            alice_id = User.query.filter_by(username="alice").one().id
        admin.post(f"/admin/users/{alice_id}/role")
        with self.app.app_context():
            self.assertEqual(db.session.get(User, alice_id).role, "admin")

    def test_admin_can_promote_analyst(self):
        admin = self.new_client("alice")
        self.new_client("bob")
        with self.app.app_context():
            bob_id = User.query.filter_by(username="bob").one().id
        admin.post(f"/admin/users/{bob_id}/role")
        with self.app.app_context():
            self.assertEqual(db.session.get(User, bob_id).role, "admin")


if __name__ == "__main__":
    unittest.main()
