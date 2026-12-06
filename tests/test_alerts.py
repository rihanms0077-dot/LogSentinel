"""Stage 6 tests: in-app alerts and email alerts."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_app
from app.extensions import db
from app.mailer import clean_header
from app.models import Alert, LogUpload, User

CLEAN = os.path.join(os.path.dirname(test_app.HERE), "datasets", "02_clean_no_attacks.log")


def clean_bytes():
    with open(CLEAN, "rb") as handle:
        return handle.read()


class AlertTestCase(test_app.AppTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.new_client("alice")
        self.analyst = self.new_client("carol")

    def alerts_for(self, name):
        with self.app.app_context():
            user = User.query.filter_by(username=name).one()
            return Alert.query.filter_by(user_id=user.id).order_by(Alert.id).all()

    def set_pref(self, name, **fields):
        with self.app.app_context():
            user = User.query.filter_by(username=name).one()
            for key, value in fields.items():
                setattr(user, key, value)
            db.session.commit()

    def turn_mail_on(self):
        self.app.config.update(MAIL_USERNAME="sender@example.com", MAIL_PASSWORD="app-pass",
                               MAIL_SERVER="smtp.test", MAIL_PORT=587)


class InAppAlertTests(AlertTestCase):
    def test_everyone_gets_an_alert_after_a_risky_scan(self):
        self.upload(self.admin, self.sample_bytes())
        for name in ("alice", "carol"):
            rows = self.alerts_for(name)
            self.assertEqual(len(rows), 1, name)
            self.assertEqual(rows[0].level, "High")
            self.assertIn("High-risk IP", rows[0].title)
            self.assertIn("203.0.113.150", rows[0].message)       # the worst attacker
            self.assertFalse(rows[0].is_read)
        page = self.analyst.get("/alerts/").data
        self.assertIn(b"access.log", page)
        self.assertIn(b'class="badge"', self.analyst.get("/").data)

    def test_clean_log_raises_no_alert(self):
        self.upload(self.admin, clean_bytes(), "clean.log")
        self.assertEqual(self.alerts_for("alice"), [])
        self.assertEqual(self.alerts_for("carol"), [])
        self.assertNotIn(b'class="badge"', self.admin.get("/").data)

    def test_in_app_alerts_can_be_turned_off(self):
        self.set_pref("carol", alert_in_app=False)
        self.upload(self.admin, self.sample_bytes())
        self.assertEqual(self.alerts_for("carol"), [])
        self.assertEqual(len(self.alerts_for("alice")), 1)

    def test_level_setting_medium_includes_medium_only_scans(self):
        # 01_demo_small has attackers of several levels; use it and compare levels.
        with open(os.path.join(os.path.dirname(CLEAN), "01_demo_small.log"), "rb") as handle:
            data = handle.read()
        self.upload(self.admin, data, "demo.log")
        with self.app.app_context():
            up = LogUpload.query.one()
            high, medium = up.high_count, up.medium_count
        self.assertGreater(high, 0)
        self.assertEqual(len(self.alerts_for("carol")), 1)       # default level "high"
        # A Medium-only upload: edit the stored counts, then ask both levels.
        self.set_pref("carol", alert_level="medium")
        self.admin.post("/alerts/read-all")                      # so a replaced alert can't hide a new one
        with self.app.app_context():
            from app.alerts import notify_scan
            up = LogUpload.query.one()
            up.high_count, up.medium_count = 0, 2
            notify_scan(up, send_email=False)
            db.session.commit()
        carol_rows = self.alerts_for("carol")
        self.assertEqual(carol_rows[-1].level, "Medium")
        self.assertEqual(len(self.alerts_for("alice")), 1)       # alice stays on "high": no new one
        self.assertEqual(len(carol_rows), 1)                     # her unread one was replaced, not piled up

    def test_rescan_replaces_unread_alert_and_sends_no_email(self):
        self.turn_mail_on()
        self.set_pref("carol", alert_email=True)
        with mock.patch("app.mailer.smtplib.SMTP") as smtp:
            location = self.upload(self.admin, self.sample_bytes()).headers["Location"]
            self.assertEqual(smtp.call_count, 1)
            self.admin.post(location + "/rescan")
            self.assertEqual(smtp.call_count, 1)                 # no second email
        self.assertEqual(len(self.alerts_for("carol")), 1)

    def test_open_marks_read_and_mark_all_works(self):
        location = self.upload(self.admin, self.sample_bytes()).headers["Location"]
        alert_id = self.alerts_for("carol")[0].id
        response = self.analyst.get(f"/alerts/{alert_id}/open")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], location)
        self.assertTrue(self.alerts_for("carol")[0].is_read)
        self.assertFalse(self.alerts_for("alice")[0].is_read)
        self.admin.post("/alerts/read-all")
        self.assertTrue(self.alerts_for("alice")[0].is_read)

    def test_alerts_are_private_and_need_sign_in(self):
        self.upload(self.admin, self.sample_bytes())
        alice_alert = self.alerts_for("alice")[0].id
        self.assertEqual(self.analyst.get(f"/alerts/{alice_alert}/open").status_code, 404)
        self.assertFalse(self.alerts_for("alice")[0].is_read)
        anon = self.app.test_client()
        self.assertEqual(anon.get("/alerts/").status_code, 302)
        self.assertEqual(anon.post("/alerts/read-all").status_code, 302)

    def test_deleting_the_upload_removes_its_alerts(self):
        location = self.upload(self.admin, self.sample_bytes()).headers["Location"]
        self.admin.post(location + "/delete")
        with self.app.app_context():
            self.assertEqual(Alert.query.count(), 0)


class EmailAlertTests(AlertTestCase):
    def test_email_sent_only_to_people_who_asked(self):
        self.turn_mail_on()
        self.set_pref("carol", alert_email=True)
        with mock.patch("app.mailer.smtplib.SMTP") as smtp:
            self.upload(self.admin, self.sample_bytes())
        self.assertEqual(smtp.call_count, 1)
        server = smtp.return_value.__enter__.return_value
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("sender@example.com", "app-pass")
        sent = server.send_message.call_args[0][0]
        self.assertEqual(sent["To"], "carol@example.com")
        self.assertIn("High-risk", sent["Subject"])
        self.assertIn("203.0.113.150", sent.get_content())

    def test_no_email_when_server_not_configured(self):
        self.set_pref("carol", alert_email=True)
        with mock.patch("app.mailer.smtplib.SMTP") as smtp:
            self.upload(self.admin, self.sample_bytes())
        smtp.assert_not_called()
        self.assertEqual(len(self.alerts_for("carol")), 1)       # in-app still works

    def test_mail_failure_never_breaks_the_scan(self):
        self.turn_mail_on()
        self.set_pref("carol", alert_email=True)
        with mock.patch("app.mailer.smtplib.SMTP", side_effect=OSError("down")):
            response = self.upload(self.admin, self.sample_bytes())
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertEqual(LogUpload.query.one().status, "done")
        self.assertEqual(len(self.alerts_for("carol")), 1)

    def test_headers_cannot_be_injected(self):
        text = clean_header("evil.log\r\nBcc: attacker@example.com")
        self.assertNotIn("\n", text)
        self.assertNotIn("\r", text)
        self.assertLessEqual(len(clean_header("x" * 500)), 150)


class AlertSettingsTests(AlertTestCase):
    def test_save_alert_settings(self):
        self.analyst.post("/settings/alerts", data={"alert_in_app": "on", "alert_email": "on",
                                                    "alert_level": "medium"})
        with self.app.app_context():
            user = User.query.filter_by(username="carol").one()
            self.assertEqual((user.alert_in_app_pref, user.alert_email_pref,
                              user.alert_level_pref), (True, True, "medium"))
        self.analyst.post("/settings/alerts", data={"alert_level": "high"})   # both boxes off
        with self.app.app_context():
            user = User.query.filter_by(username="carol").one()
            self.assertEqual((user.alert_in_app_pref, user.alert_email_pref), (False, False))

    def test_invalid_level_is_refused(self):
        self.analyst.post("/settings/alerts", data={"alert_level": "everything"})
        with self.app.app_context():
            self.assertIsNone(User.query.filter_by(username="carol").one().alert_level)

    def test_defaults_are_in_app_on_email_off_high_only(self):
        with self.app.app_context():
            user = User.query.filter_by(username="carol").one()
            self.assertEqual((user.alert_in_app_pref, user.alert_email_pref,
                              user.alert_level_pref), (True, False, "high"))

    def test_settings_page_explains_when_email_is_not_set_up(self):
        page = self.analyst.get("/settings/").data
        self.assertIn(b"Email is not set up", page)
        self.assertNotIn(b"Send me a test email", page)
        self.turn_mail_on()
        page = self.analyst.get("/settings/").data
        self.assertIn(b"Send me a test email", page)

    def test_test_email_button(self):
        response = self.analyst.post("/settings/alerts/test", follow_redirects=True)
        self.assertIn(b"not set up", response.data)
        self.turn_mail_on()
        with mock.patch("app.mailer.smtplib.SMTP") as smtp:
            response = self.analyst.post("/settings/alerts/test", follow_redirects=True)
        self.assertIn(b"Test email sent to carol@example.com", response.data)
        server = smtp.return_value.__enter__.return_value
        self.assertEqual(server.send_message.call_args[0][0]["To"], "carol@example.com")
        with mock.patch("app.mailer.smtplib.SMTP", side_effect=OSError("no")):
            response = self.analyst.post("/settings/alerts/test", follow_redirects=True)
        self.assertIn(b"Could not send", response.data)
        self.assertNotIn(b"app-pass", response.data)             # never echo the password


if __name__ == "__main__":
    unittest.main()
