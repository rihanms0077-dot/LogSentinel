"""Stage 5 tests: IP investigation, request explorer, PDF and CSV reports."""

import csv
import io
import unittest

import test_app
from app.models import CustomRuleRow, StoredFinding
from app.reports import csv_safe, pdf_text


def hostile_line(path, agent="curl/8", ip="203.0.113.50", status=200):
    return (f'{ip} - - [26/Nov/2026:10:00:00 +0530] "GET {path} HTTP/1.1" {status} 10 "-" '
            f'"{agent}"\n').encode("utf-8")


class Base(test_app.AppTestCase):
    def scanned(self, client, content=None):
        return self.upload(client, content or self.sample_bytes()).headers["Location"]


class IpProfileTests(Base):
    def test_profile_shows_story_and_counts(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        page = client.get(f"{location}/ip/203.0.113.150")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Multi-stage attack", page.data)
        self.assertIn(b"Brute-force login attack", page.data)
        self.assertIn(b"not a person", page.data)

    def test_bad_unknown_and_foreign_ips(self):
        self.new_client("alice")
        bob = self.new_client("bob")
        carol = self.new_client("carol")
        location = self.scanned(bob)
        for bad in ("not-an-ip", "999.1.1.1", "203.0.113.7%27", "..%2F..%2Fetc"):
            self.assertEqual(bob.get(f"{location}/ip/{bad}").status_code, 404, bad)
        self.assertEqual(bob.get(f"{location}/ip/198.51.100.250").status_code, 404)
        self.assertEqual(carol.get(f"{location}/ip/203.0.113.7").status_code, 404)
        self.assertEqual(self.app.test_client().get(f"{location}/ip/203.0.113.7").status_code, 302)

    def test_log_text_is_escaped_on_profile(self):
        client = self.new_client("alice")
        data = hostile_line("/x?q=<script>alert(1)</script>", agent="<img src=x onerror=alert(2)>")
        location = self.scanned(client, data)
        page = client.get(f"{location}/ip/203.0.113.50").data
        self.assertNotIn(b"<script>alert(1)</script>", page)
        self.assertNotIn(b"<img src=x", page)


    def test_ipv6_is_normalised(self):
        client = self.new_client("alice")
        data = hostile_line("/index.html", ip="2001:db8::1")
        location = self.scanned(client, data)
        self.assertEqual(client.get(f"{location}/ip/2001:db8::1").status_code, 200)
        self.assertEqual(client.get(f"{location}/ip/2001:0DB8:0:0:0:0:0:1").status_code, 200)


class ExplorerTests(Base):
    def count(self, client, location, query):
        page = client.get(f"{location}/requests?{query}").data.decode()
        import re
        m = re.search(r"([\d,]+) of ([\d,]+) requests match", page)
        return int(m.group(1).replace(",", "")), int(m.group(2).replace(",", "")), page

    def test_filters(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        total, all_total, _ = self.count(client, location, "")
        self.assertEqual(total, all_total)
        self.assertEqual(all_total, 1769)
        ip_total, _, _ = self.count(client, location, "ip=203.0.113.7")
        self.assertGreater(ip_total, 10)
        self.assertLess(ip_total, all_total)
        four, _, _ = self.count(client, location, "status=4xx")
        exact, _, _ = self.count(client, location, "status=404")
        self.assertGreaterEqual(four, exact)
        self.assertGreater(exact, 0)
        post, _, _ = self.count(client, location, "method=post")
        get, _, _ = self.count(client, location, "method=GET")
        self.assertEqual(post + get + self.count(client, location, "method=HEAD")[0]
                         + self.count(client, location, "method=PUT")[0]
                         + self.count(client, location, "method=DELETE")[0], all_total)
        both, _, _ = self.count(client, location, "ip=203.0.113.7&status=401")
        self.assertGreater(both, 0)

    def test_text_search_is_plain_not_regex(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        self.assertEqual(self.count(client, location, "q=.*")[0], 0)
        self.assertEqual(self.count(client, location, "q=%28%3F%3A")[0], 0)   # "(?:"
        self.assertGreater(self.count(client, location, "q=login")[0], 0)
        self.assertEqual(self.count(client, location, "q=LOGIN")[0],
                         self.count(client, location, "q=login")[0])

    def test_paging(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        total, _, page1 = self.count(client, location, "status=200")
        self.assertGreater(total, 100)
        self.assertIn("Page 1 of ", page1)
        self.assertIn("Next", page1)
        page2 = client.get(f"{location}/requests?status=200&page=2").data.decode()
        self.assertIn("Page 2 of ", page2)
        self.assertIn("Previous", page2)
        far = client.get(f"{location}/requests?status=200&page=999").data.decode()
        import re
        pages = int(re.search(r"Page \d+ of (\d+)", far).group(1))
        self.assertIn(f"Page {pages} of {pages}", far)
        junk = client.get(f"{location}/requests?page=abc")
        self.assertEqual(junk.status_code, 200)

    def test_bad_ip_filter_and_privacy(self):
        self.new_client("alice")
        bob = self.new_client("bob")
        carol = self.new_client("carol")
        location = self.scanned(bob)
        page = bob.get(f"{location}/requests?ip=not-an-ip").data
        self.assertIn(b"not a valid IP", page)
        self.assertEqual(carol.get(f"{location}/requests").status_code, 404)

    def test_log_text_is_escaped(self):
        client = self.new_client("alice")
        location = self.scanned(client, hostile_line("/<script>alert(1)</script>"))
        page = client.get(f"{location}/requests").data
        self.assertNotIn(b"<script>alert(1)</script>", page)
        self.assertIn(b"&lt;script&gt;", page)


class ReportTests(Base):
    def test_pdf_downloads(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        response = client.get(f"{location}/report.pdf")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF"))
        self.assertIn("attachment", response.headers["Content-Disposition"])
        self.assertGreater(len(response.data), 5000)

    def test_pdf_survives_hostile_log_content(self):
        client = self.new_client("alice")
        lines = b"".join([
            hostile_line("/<b>bold</b>&amp;<para>%s%d</para>' OR 1=1--", agent="漢字 ŝ"),
            hostile_line("/a" + "x" * 5000 + "?id=1 UNION SELECT 1,2", ip="203.0.113.51"),
            hostile_line("/../../etc/passwd", agent="</font><font size=999>", ip="203.0.113.52"),
        ])
        location = self.scanned(client, lines)
        response = client.get(f"{location}/report.pdf")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF"))

    def test_pdf_for_clean_log_and_failed_scan(self):
        client = self.new_client("alice")
        location = self.scanned(client, hostile_line("/index.html", status=200))
        self.assertEqual(client.get(f"{location}/report.pdf").status_code, 200)
        failed = self.upload(client, b"hello\nnot a log\n").headers["Location"]
        self.assertEqual(client.get(f"{failed}/report.pdf").status_code, 404)
        self.assertEqual(client.get(f"{failed}/findings.csv").status_code, 404)

    def test_reports_are_private(self):
        self.new_client("alice")
        bob = self.new_client("bob")
        carol = self.new_client("carol")
        location = self.scanned(bob)
        for suffix in ("/report.pdf", "/findings.csv"):
            self.assertEqual(carol.get(location + suffix).status_code, 404)
            self.assertEqual(self.app.test_client().get(location + suffix).status_code, 302)

    def test_csv_content(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        response = client.get(f"{location}/findings.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.mimetype)
        rows = list(csv.reader(io.StringIO(response.data.decode("utf-8-sig"))))
        self.assertEqual(rows[0][0], "ip")
        with self.app.app_context():
            self.assertEqual(len(rows) - 1, StoredFinding.query.count())
        self.assertTrue(any(r[0] == "203.0.113.7" and "Brute" in r[1] for r in rows[1:]))

    def test_csv_neutralises_spreadsheet_formulas(self):
        self.assertEqual(csv_safe("=HYPERLINK(\"http://evil\")"), "'=HYPERLINK(\"http://evil\")")
        for start in ("=", "+", "-", "@"):
            self.assertTrue(csv_safe(start + "x").startswith("'"))
        self.assertEqual(csv_safe("normal"), "normal")
        self.assertEqual(csv_safe(None), "")
        # end to end: a user-chosen rule name and a reviewer note
        client = self.new_client("alice")
        location = self.scanned(client)
        client.post("/rules", data={"name": "=cmd|' /C calc'!A0", "severity": "Medium",
                                    "kind": "match", "field": "path", "operator": "contains",
                                    "value": "/about", "status": "", "threshold": "",
                                    "window": "", "path_contains": ""})
        client.post(location + "/rescan")
        with self.app.app_context():
            fid = StoredFinding.query.filter_by(ip="203.0.113.7").first().id
        client.post(f"/findings/{fid}/review", data={"status": "confirmed", "note": "+1+1"})
        text = client.get(f"{location}/findings.csv").data.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text)))
        for row in rows[1:]:
            for cell in row:
                self.assertFalse(cell.startswith(("=", "+", "-", "@")), cell)
        self.assertTrue(any("cmd" in r[1] for r in rows[1:]))

    def test_pdf_text_helper(self):
        self.assertNotIn("<", pdf_text("<b>x</b>"))
        self.assertEqual(pdf_text("漢"), "?")
        self.assertTrue(pdf_text("a" * 500, 10).endswith("..."))

    def test_links_exist_on_pages(self):
        client = self.new_client("alice")
        location = self.scanned(client)
        page = client.get(location).data
        for needle in (b"report.pdf", b"findings.csv", b"/requests", b"/ip/203.0.113.7"):
            self.assertIn(needle, page)


if __name__ == "__main__":
    unittest.main()
