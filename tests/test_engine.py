"""Automated tests for the LogSentinel engine.

Run from the project folder with:
    python -m unittest discover -s tests -v

Principles (from the project plan):
  * every rule gets at least one positive and one benign example
  * normal traffic must not produce an unreasonable number of alerts
  * expected results come from an answer key, not from the detector itself
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sentinel import analyze, parse_lines, Settings          # noqa: E402
from sentinel.parser import parse_line                       # noqa: E402
from tools.generate_sample_logs import generate, _line, IST  # noqa: E402
from datetime import datetime, timedelta                     # noqa: E402

START = datetime(2026, 11, 26, 9, 0, 0, tzinfo=IST)


def make_lines(ip, specs, agent="Mozilla/5.0 test", step=1):
    """Build log lines: specs is a list of (method, path, status)."""
    out = []
    ts = START
    for method, path, status in specs:
        out.append(_line(ip, ts, method, path, status, 100, agent)[1])
        ts += timedelta(seconds=step)
    return out


def run(lines, **kwargs):
    entries, skipped = parse_lines(lines)
    return analyze(entries, skipped_lines=skipped, **kwargs)


def keys_for(result, ip):
    return {f.rule_key for f in result.findings if f.ip == ip}


class ParserTests(unittest.TestCase):
    def test_parses_standard_line(self):
        line = ('203.0.113.7 - - [26/Nov/2026:18:49:01 +0530] '
                '"POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"')
        e = parse_line(line, 1)
        self.assertEqual(e.ip, "203.0.113.7")
        self.assertEqual(e.method, "POST")
        self.assertEqual(e.path, "/login")
        self.assertEqual(e.status, 401)
        self.assertEqual(e.size, 512)
        self.assertEqual(e.agent, "Mozilla/5.0")
        self.assertEqual(e.time.hour, 18)
        self.assertEqual(e.time.utcoffset(), timedelta(hours=5, minutes=30))

    def test_path_with_spaces_and_quotes(self):
        line = ('198.51.100.23 - - [26/Nov/2026:12:00:00 +0530] '
                '"GET /products?id=1\' OR \'1\'=\'1 HTTP/1.1" 200 10 "-" "x"')
        e = parse_line(line, 1)
        self.assertEqual(e.path, "/products?id=1' OR '1'='1")

    def test_bad_lines_are_skipped_not_fatal(self):
        entries, skipped = parse_lines(["not a log line", "", "also bad ]["])
        self.assertEqual(entries, [])
        self.assertEqual(skipped, 2)

    def test_dash_size_and_missing_agent(self):
        line = '10.0.0.1 - - [26/Nov/2026:12:00:00 +0530] "GET / HTTP/1.1" 304 -'
        e = parse_line(line, 1)
        self.assertEqual(e.size, 0)
        self.assertEqual(e.agent, "-")

    def test_generated_file_parses_completely(self):
        lines, _ = generate(42)
        entries, skipped = parse_lines(lines)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(entries), len(lines))


class DetectionAgainstAnswerKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines, cls.expected = generate(42)
        cls.result = run(cls.lines)

    def test_each_attacker_gets_exactly_the_expected_findings(self):
        for ip, kinds in self.expected.items():
            self.assertEqual(
                keys_for(self.result, ip), set(kinds),
                f"Unexpected findings for {ip}",
            )

    def test_normal_traffic_raises_no_alerts(self):
        normal = [r for r in self.result.ip_risks if r.ip.startswith("198.18.")]
        self.assertEqual(normal, [], "Normal visitors were flagged: "
                         + ", ".join(r.ip for r in normal))

    def test_quiet_visitor_is_not_flagged(self):
        self.assertEqual(keys_for(self.result, "192.0.2.200"), set())

    def test_risk_levels_are_sensible(self):
        levels = {r.ip: r.level for r in self.result.ip_risks}
        self.assertEqual(levels["203.0.113.7"], "High")      # 60 failed logins
        self.assertEqual(levels["203.0.113.150"], "High")    # mixed attack
        self.assertEqual(levels["192.0.2.88"], "Low")        # 4 quiet probes

    def test_brute_force_success_note(self):
        f = next(f for f in self.result.findings
                 if f.ip == "203.0.113.7" and f.rule_key == "brute_force")
        self.assertEqual(f.count, 60)
        self.assertTrue(any("successful login" in n for n in f.notes))
        # the mixed attacker never logged in successfully
        g = next(f for f in self.result.findings
                 if f.ip == "203.0.113.150" and f.rule_key == "brute_force")
        self.assertEqual(g.notes, [])

    def test_findings_carry_evidence_mitre_and_fixes(self):
        for f in self.result.findings:
            d = f.to_dict()
            self.assertTrue(d["evidence"], f"{f.rule_key} has no evidence")
            self.assertTrue(d["fixes"], f"{f.rule_key} has no fixes")
            self.assertIn(f.ip, d["evidence"][0])
        sql = next(f for f in self.result.findings if f.rule_key == "sql_injection")
        self.assertEqual(sql.mitre_id, "T1190")
        brute = next(f for f in self.result.findings if f.rule_key == "brute_force")
        self.assertEqual(brute.mitre_id, "T1110")

    def test_summary_timeline_and_counts(self):
        self.assertGreater(self.result.total_entries, 1500)
        self.assertEqual(self.result.skipped_lines, 0)
        self.assertTrue(self.result.attack_summary)
        self.assertTrue(self.result.timeline)
        self.assertEqual(
            sum(b["requests"] for b in self.result.timeline),
            self.result.total_entries,
        )
        self.assertGreater(sum(b["attacks"] for b in self.result.timeline), 0)


class RuleUnitTests(unittest.TestCase):
    """One positive and one benign example for each rule."""

    def test_sql_injection_positive_and_benign(self):
        bad = run(make_lines("203.0.113.1", [("GET", "/p?id=1 UNION SELECT 1,2--", 200)]))
        self.assertIn("sql_injection", keys_for(bad, "203.0.113.1"))
        good = run(make_lines("203.0.113.2", [
            ("GET", "/search?q=rock+and+roll", 200),
            ("GET", "/products?name=O%27Brien", 200),
            ("GET", "/blog/what-is-sql-injection", 200),
        ]))
        self.assertEqual(keys_for(good, "203.0.113.2"), set())

    def test_traversal_positive_and_benign(self):
        bad = run(make_lines("203.0.113.3", [("GET", "/f?x=..%2f..%2fetc/passwd", 404)]))
        self.assertIn("path_traversal", keys_for(bad, "203.0.113.3"))
        good = run(make_lines("203.0.113.4", [("GET", "/download?file=report.pdf", 200)]))
        self.assertEqual(keys_for(good, "203.0.113.4"), set())

    def test_double_encoded_traversal(self):
        bad = run(make_lines("203.0.113.5", [("GET", "/f?x=%252e%252e%252fetc/passwd", 404)]))
        self.assertIn("path_traversal", keys_for(bad, "203.0.113.5"))

    def test_xss_positive_and_benign(self):
        bad = run(make_lines("203.0.113.6", [("GET", "/s?q=%3Cscript%3Ealert(1)%3C/script%3E", 200)]))
        self.assertIn("xss", keys_for(bad, "203.0.113.6"))
        good = run(make_lines("203.0.113.8", [("GET", "/blog/script-writing-tips", 200)]))
        self.assertEqual(keys_for(good, "203.0.113.8"), set())

    def test_scanner_agent_positive_and_benign(self):
        bad = run(make_lines("203.0.113.9", [("GET", "/", 200)], agent="sqlmap/1.7"))
        self.assertIn("scanner", keys_for(bad, "203.0.113.9"))
        good = run(make_lines("203.0.113.10", [("GET", "/", 200)]))
        self.assertEqual(keys_for(good, "203.0.113.10"), set())

    def test_sensitive_probe_positive_and_benign(self):
        bad = run(make_lines("203.0.113.11", [("GET", "/.env", 404)]))
        self.assertIn("sensitive_probe", keys_for(bad, "203.0.113.11"))
        good = run(make_lines("203.0.113.12", [("GET", "/environment-report", 200)]))
        self.assertEqual(keys_for(good, "203.0.113.12"), set())

    def test_brute_force_threshold_and_window(self):
        specs = [("POST", "/login", 401)] * 10
        hit = run(make_lines("203.0.113.13", specs, step=5))      # 10 in 45 s
        self.assertIn("brute_force", keys_for(hit, "203.0.113.13"))
        few = run(make_lines("203.0.113.14", specs[:9], step=5))  # only 9
        self.assertEqual(keys_for(few, "203.0.113.14"), set())
        slow = run(make_lines("203.0.113.15", specs, step=120))   # spread over 18 min
        self.assertEqual(keys_for(slow, "203.0.113.15"), set())

    def test_error_spike_threshold(self):
        hit = run(make_lines("203.0.113.16", [("GET", f"/x{i}", 404) for i in range(30)], step=2))
        self.assertIn("error_spike", keys_for(hit, "203.0.113.16"))
        few = run(make_lines("203.0.113.17", [("GET", f"/x{i}", 404) for i in range(29)], step=2))
        self.assertEqual(keys_for(few, "203.0.113.17"), set())

    def test_settings_can_change_thresholds(self):
        specs = [("POST", "/login", 401)] * 4
        lines = make_lines("203.0.113.18", specs)
        self.assertEqual(keys_for(run(lines), "203.0.113.18"), set())
        strict = run(lines, settings=Settings(brute_force_attempts=3))
        self.assertIn("brute_force", keys_for(strict, "203.0.113.18"))


class ListAndCustomRuleTests(unittest.TestCase):
    def test_blocklist_flags_even_harmless_requests(self):
        lines = make_lines("192.0.2.200", [("GET", "/", 200)] * 3)
        self.assertEqual(keys_for(run(lines), "192.0.2.200"), set())
        flagged = run(lines, blocklist=["192.0.2.200"])
        self.assertEqual(keys_for(flagged, "192.0.2.200"), {"blocked_ip"})

    def test_whitelist_suppresses_findings(self):
        lines = make_lines("203.0.113.20", [("GET", "/p?id=1 UNION SELECT 1--", 200)])
        self.assertIn("sql_injection", keys_for(run(lines), "203.0.113.20"))
        self.assertEqual(keys_for(run(lines, whitelist=["203.0.113.20"]), "203.0.113.20"), set())

    def test_custom_match_rule(self):
        rule = {"name": "Admin page access", "severity": "Medium", "type": "match",
                "field": "path", "operator": "starts_with", "value": "/admin"}
        lines = make_lines("203.0.113.21", [("GET", "/admin/users", 200)])
        result = run(lines, custom_rules=[rule])
        f = next(f for f in result.findings if f.ip == "203.0.113.21")
        self.assertEqual(f.name, "Admin page access")
        self.assertEqual(f.rule_key, "custom")

    def test_custom_threshold_rule(self):
        rule = {"name": "Many 403s", "severity": "High", "type": "threshold",
                "status": 403, "threshold": 5, "window": 60}
        lines = make_lines("203.0.113.22", [("GET", f"/x{i}", 403) for i in range(6)])
        result = run(lines, custom_rules=[rule])
        self.assertIn("custom", keys_for(result, "203.0.113.22"))
        few = run(lines[:4], custom_rules=[rule])
        self.assertEqual(keys_for(few, "203.0.113.22"), set())

    def test_unsafe_or_invalid_rules_are_rejected(self):
        bad_rules = [
            {"name": "", "type": "match", "field": "path", "operator": "contains", "value": "x"},
            {"name": "r", "type": "match", "field": "path", "operator": "regex", "value": "(a+)+$"},
            {"name": "r", "type": "match", "field": "body", "operator": "contains", "value": "x"},
            {"name": "r", "type": "match", "field": "path", "operator": "contains", "value": ""},
            {"name": "r", "type": "match", "field": "path", "operator": "contains", "value": "x" * 500},
            {"name": "r", "type": "match", "field": "path", "operator": "contains", "value": "x", "severity": "Extreme"},
            {"name": "r", "type": "threshold", "status": 99, "threshold": 5, "window": 60},
            {"name": "r", "type": "threshold", "status": 404, "threshold": 1, "window": 60},
            {"name": "r", "type": "threshold", "status": 404, "threshold": 5, "window": 0},
            {"name": "r", "type": "python", "value": "__import__('os').system('x')"},
        ]
        for rule in bad_rules:
            with self.assertRaises(ValueError, msg=str(rule)):
                run(make_lines("203.0.113.23", [("GET", "/", 200)]), custom_rules=[rule])


if __name__ == "__main__":
    unittest.main()
