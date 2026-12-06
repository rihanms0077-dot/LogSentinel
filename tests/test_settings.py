"""Settings tests: appearance, display, account, data deletion, responsive markup."""

import os
import unittest

import test_app
from app.extensions import db
from app.models import CustomRuleRow, IpListEntry, LogUpload, StoredFinding, User

NEW_PASSWORD = "Another9Pass"


def log_line(ip="203.0.113.50", hour="10"):
    return (f'{ip} - - [26/Nov/2026:{hour}:00:00 +0530] "GET /index.html HTTP/1.1" 200 10 '
            f'"-" "curl/8"\n').encode()


class SettingsBase(test_app.AppTestCase):
    def pref(self, name, field):
        with self.app.app_context():
            return getattr(User.query.filter_by(username=name).one(), field)

    def user_exists(self, name):
        with self.app.app_context():
            return User.query.filter_by(username=name).first() is not None


class AppearanceTests(SettingsBase):
    def test_defaults_and_page_loads(self):
        client = self.new_client("alice")
        page = client.get("/settings/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'data-text="normal"', page.data)
        self.assertNotIn(b"data-theme=", page.data)          # follows the device

    def test_save_theme_text_and_compact(self):
        client = self.new_client("alice")
        client.post("/settings/appearance", data={"theme": "dark", "text_size": "large",
                                                  "compact": "on"})
        page = client.get("/").data
        self.assertIn(b'data-theme="dark"', page)
        self.assertIn(b'data-text="large"', page)
        self.assertIn(b'data-compact="yes"', page)
        client.post("/settings/appearance", data={"theme": "system", "text_size": "small"})
        page = client.get("/").data
        self.assertNotIn(b"data-theme=", page)
        self.assertIn(b'data-compact="no"', page)

    def test_invalid_values_rejected(self):
        client = self.new_client("alice")
        client.post("/settings/appearance", data={"theme": "neon", "text_size": "huge"})
        client.post("/settings/appearance", data={"theme": '"><script>', "text_size": "normal"})
        self.assertIsNone(self.pref("alice", "theme"))
        self.assertNotIn(b"<script>", client.get("/").data)

    def test_settings_are_per_user(self):
        alice = self.new_client("alice")
        bob = self.new_client("bob")
        alice.post("/settings/appearance", data={"theme": "dark", "text_size": "large"})
        self.assertNotIn(b'data-theme="dark"', bob.get("/").data)

    def test_login_required(self):
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get("/settings/").status_code, 302)
        self.assertEqual(anonymous.post("/settings/appearance",
                                        data={"theme": "dark", "text_size": "large"}).status_code, 302)


class DisplayTests(SettingsBase):
    def explorer_time(self, client, location):
        page = client.get(location + "/requests").data.decode()
        import re
        return re.search(r"<td>(\d\d-\d\d \d\d:\d\d:\d\d)</td>", page).group(1)

    def test_time_modes_convert_correctly(self):
        client = self.new_client("alice")
        location = self.upload(client, log_line(hour="10")).headers["Location"]
        self.assertEqual(self.explorer_time(client, location), "11-26 10:00:00")     # as in log (+05:30)
        client.post("/settings/display", data={"time_display": "utc", "page_size": "100"})
        self.assertEqual(self.explorer_time(client, location), "11-26 04:30:00")
        client.post("/settings/display", data={"time_display": "ist", "page_size": "100"})
        self.assertEqual(self.explorer_time(client, location), "11-26 10:00:00")
        page = client.get(location + "/requests").data
        self.assertIn(b"India time (IST)", page)

    def test_utc_log_time_shows_in_ist(self):
        client = self.new_client("alice")
        data = (b'203.0.113.50 - - [26/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n')
        location = self.upload(client, data).headers["Location"]
        client.post("/settings/display", data={"time_display": "ist", "page_size": "100"})
        self.assertEqual(self.explorer_time(client, location), "11-26 15:30:00")

    def test_page_size_changes_paging(self):
        client = self.new_client("alice")
        location = self.upload(client, self.sample_bytes()).headers["Location"]
        import re
        def pages():
            page = client.get(location + "/requests").data.decode()
            return int(re.search(r"Page 1 of (\d+)", page).group(1))
        at100 = pages()
        client.post("/settings/display", data={"time_display": "log", "page_size": "25"})
        self.assertGreater(pages(), at100)
        client.post("/settings/display", data={"time_display": "log", "page_size": "200"})
        self.assertLess(pages(), at100)

    def test_invalid_display_values_rejected(self):
        client = self.new_client("alice")
        client.post("/settings/display", data={"time_display": "mars", "page_size": "100"})
        client.post("/settings/display", data={"time_display": "utc", "page_size": "99999"})
        client.post("/settings/display", data={"time_display": "utc", "page_size": "abc"})
        self.assertIsNone(self.pref("alice", "time_display"))
        self.assertIsNone(self.pref("alice", "page_size"))


class AccountTests(SettingsBase):
    def test_change_password(self):
        client = self.new_client("alice")
        client.post("/settings/password", data={
            "current_password": PASSWORD, "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD})
        fresh = self.app.test_client()
        self.assertIn(b"Wrong username or password", self.login(fresh, "alice", PASSWORD).data)
        self.assertNotIn(b"Wrong username or password", self.login(fresh, "alice", NEW_PASSWORD).data)

    def test_password_change_rules(self):
        client = self.new_client("alice")
        bad = [
            dict(current_password="Wrong12345", new_password=NEW_PASSWORD, confirm_password=NEW_PASSWORD),
            dict(current_password=PASSWORD, new_password=NEW_PASSWORD, confirm_password="Different9Pass"),
            dict(current_password=PASSWORD, new_password="short1", confirm_password="short1"),
            dict(current_password=PASSWORD, new_password="onlyletters", confirm_password="onlyletters"),
            dict(current_password=PASSWORD, new_password="12345678", confirm_password="12345678"),
            dict(current_password=PASSWORD, new_password="alice12345", confirm_password="alice12345"),
        ]
        for data in bad:
            client.post("/settings/password", data=data)
        with self.app.app_context():
            self.assertTrue(User.query.filter_by(username="alice").one().check_password(PASSWORD))

    def test_change_email(self):
        client = self.new_client("alice")
        self.new_client("bob")
        client.post("/settings/email", data={"email": "New@Example.com", "current_password": PASSWORD})
        self.assertEqual(self.pref("alice", "email"), "new@example.com")
        client.post("/settings/email", data={"email": "bob@example.com", "current_password": PASSWORD})
        client.post("/settings/email", data={"email": "not-an-email", "current_password": PASSWORD})
        client.post("/settings/email", data={"email": "x@example.com", "current_password": "Wrong12345"})
        self.assertEqual(self.pref("alice", "email"), "new@example.com")

    def test_account_pages_need_login(self):
        anonymous = self.app.test_client()
        for route in ("password", "email", "delete-uploads", "delete-account"):
            self.assertEqual(anonymous.post("/settings/" + route, data={}).status_code, 302)


class DeletionTests(SettingsBase):
    def test_delete_uploads_keeps_account_lists_and_rules(self):
        client = self.new_client("alice")
        self.upload(client, self.sample_bytes())
        client.post("/lists", data={"ip": "10.0.0.1", "kind": "whitelist", "note": ""})
        client.post("/rules", data={"name": "r", "severity": "Low", "kind": "match", "field": "path",
                                    "operator": "contains", "value": "/x", "status": "",
                                    "threshold": "", "window": "", "path_contains": ""})
        client.post("/settings/delete-uploads", data={"current_password": "Wrong12345"})
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 1)
        client.post("/settings/delete-uploads", data={"current_password": PASSWORD})
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 0)
            self.assertEqual(StoredFinding.query.count(), 0)
            self.assertEqual(IpListEntry.query.count(), 1)
            self.assertEqual(CustomRuleRow.query.count(), 1)
        self.assertEqual(os.listdir(self.app.config["UPLOAD_FOLDER"]), [])
        self.assertTrue(self.user_exists("alice"))

    def test_delete_only_my_uploads_and_analysts_cannot(self):
        alice = self.new_client("alice")
        bob = self.new_client("bob", role="admin")
        carol = self.new_client("carol")
        self.upload(alice, self.sample_bytes())
        self.upload(bob, self.sample_bytes() + log_line())
        self.assertEqual(carol.post("/settings/delete-uploads",
                                    data={"current_password": PASSWORD}).status_code, 403)
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 2)
        bob.post("/settings/delete-uploads", data={"current_password": PASSWORD})
        with self.app.app_context():
            self.assertEqual(LogUpload.query.count(), 1)
            self.assertEqual(LogUpload.query.one().owner.username, "alice")

    def test_delete_account(self):
        self.new_client("alice")                                  # admin, stays
        bob = self.new_client("bob", role="admin")
        self.upload(bob, self.sample_bytes())
        bob.post("/lists", data={"ip": "10.0.0.1", "kind": "blocklist", "note": ""})
        bob.post("/settings/delete-account", data={"current_password": PASSWORD, "confirm": "delete"})
        self.assertTrue(self.user_exists("bob"))                  # wrong confirmation word
        bob.post("/settings/delete-account", data={"current_password": "Wrong12345", "confirm": "DELETE"})
        self.assertTrue(self.user_exists("bob"))
        response = bob.post("/settings/delete-account",
                            data={"current_password": PASSWORD, "confirm": "DELETE"})
        self.assertEqual(response.status_code, 302)
        self.assertFalse(self.user_exists("bob"))
        self.assertTrue(self.user_exists("alice"))
        with self.app.app_context():                              # shared data goes to the other admin
            self.assertEqual(LogUpload.query.count(), 1)
            self.assertEqual(IpListEntry.query.count(), 1)
            alice_id = User.query.filter_by(username="alice").one().id
            self.assertEqual(LogUpload.query.one().user_id, alice_id)
            self.assertEqual(IpListEntry.query.one().user_id, alice_id)
        self.assertEqual(len(os.listdir(self.app.config["UPLOAD_FOLDER"])), 1)
        self.assertEqual(bob.get("/").status_code, 302)           # signed out

    def test_last_admin_cannot_delete_account(self):
        admin = self.new_client("alice")
        admin.post("/settings/delete-account", data={"current_password": PASSWORD, "confirm": "DELETE"})
        self.assertTrue(self.user_exists("alice"))


class CsrfSettingsTests(test_app.CsrfTests):
    def test_settings_post_without_token_is_rejected(self):
        client = self.app.test_client()
        response = client.post("/settings/appearance", data={"theme": "dark", "text_size": "large"})
        self.assertEqual(response.status_code, 400)


class ResponsiveMarkupTests(SettingsBase):
    def test_viewport_and_menu_button(self):
        client = self.new_client("alice")
        page = client.get("/").data
        self.assertIn(b'name="viewport"', page)
        self.assertIn(b'id="nav-toggle"', page)
        self.assertIn(b"nav.js", page)
        css = client.get("/static/style.css").data
        for needle in (b"max-width:760px", b"max-width:420px", b"min-width:1400px",
                       b'data-text="small"', b'data-compact="yes"'):
            self.assertIn(needle, css)

    def test_older_user_table_gets_preference_columns(self):
        import sqlite3, tempfile
        from app import create_app
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "old.db")
        con = sqlite3.connect(path)
        con.execute("""CREATE TABLE user (id INTEGER PRIMARY KEY, username VARCHAR(40) NOT NULL,
            email VARCHAR(120) NOT NULL, password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) NOT NULL, is_active_account BOOLEAN NOT NULL,
            failed_logins INTEGER NOT NULL, locked_until DATETIME, created_at DATETIME NOT NULL,
            last_login DATETIME)""")
        con.execute("INSERT INTO user VALUES (1,'old','old@example.com','x','admin',1,0,NULL,'2026-11-20 10:00:00',NULL)")
        con.commit(); con.close()
        app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite:///" + path.replace("\\", "/"),
                          "UPLOAD_FOLDER": os.path.join(tmp, "u")})
        with app.app_context():
            user = User.query.filter_by(username="old").one()
            self.assertEqual((user.theme_pref, user.text_pref, user.time_pref, user.page_pref),
                             ("system", "normal", "log", 100))
            self.assertFalse(user.compact_pref)
            db.session.remove(); db.engine.dispose()


PASSWORD = test_app.PASSWORD

if __name__ == "__main__":
    unittest.main()
