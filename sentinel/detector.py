"""Rule-based attack detection over parsed log entries.

How it works, in short:
  1. Each request is checked against attack patterns (SQL injection, XSS ...).
  2. Per-IP behaviour is checked over time (many failed logins, many 404s).
  3. Every IP that triggered something gets a risk score and a level.
  4. Each finding is mapped to a MITRE ATT&CK technique and a fix.

Limits (we state these honestly in the report):
  * Only what is written in the log can be seen. POST bodies are not logged,
    so attacks hidden in a POST body cannot be detected.
  * Rules catch known patterns. A cleverly disguised attack may be missed.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote_plus

from .parser import LogEntry
from .remediation import get_remediation


# --------------------------------------------------------------------------
# Rule catalogue
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RuleInfo:
    key: str
    name: str
    severity: str
    base_points: int
    mitre_id: str
    mitre_name: str
    tactic: str


RULE_INFO: Dict[str, RuleInfo] = {
    "brute_force": RuleInfo("brute_force", "Brute-force login attack", "High", 40,
                            "T1110", "Brute Force", "Credential Access"),
    "sql_injection": RuleInfo("sql_injection", "SQL injection attempt", "High", 40,
                              "T1190", "Exploit Public-Facing Application", "Initial Access"),
    "path_traversal": RuleInfo("path_traversal", "Directory traversal attempt", "High", 35,
                               "T1190", "Exploit Public-Facing Application", "Initial Access"),
    "xss": RuleInfo("xss", "Cross-site scripting (XSS) attempt", "Medium", 25,
                    "T1190", "Exploit Public-Facing Application", "Initial Access"),
    "scanner": RuleInfo("scanner", "Automated vulnerability scanner", "Medium", 20,
                        "T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "sensitive_probe": RuleInfo("sensitive_probe", "Probe for sensitive files", "Low", 15,
                                "T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "error_spike": RuleInfo("error_spike", "Burst of 404 errors (directory guessing)", "Low", 15,
                            "T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance"),
    "blocked_ip": RuleInfo("blocked_ip", "Request from a blocklisted IP", "High", 50,
                           "", "", ""),
}

SEVERITY_POINTS = {"Low": 10, "Medium": 20, "High": 35}
MATCH_FIELDS = {"path", "agent", "method", "status"}
MATCH_OPERATORS = {"contains", "equals", "starts_with", "ends_with"}
MAX_VALUE_LENGTH = 200

# Score -> level
HIGH_AT = 50
MEDIUM_AT = 25

# --------------------------------------------------------------------------
# Patterns (all matched case-insensitively)
# --------------------------------------------------------------------------

SQLI = re.compile(
    "|".join([
        r"union(?:\s|\+|/\*.*?\*/)+(?:all\s+)?select",
        r"\b(?:or|and)\b\s*['\"]?\s*\d+\s*['\"]?\s*=\s*['\"]?\s*\d+",
        r"['\"]\s*(?:or|and)\s*['\"]",
        r"sleep\s*\(\s*\d+\s*\)",
        r"benchmark\s*\(",
        r"information_schema",
        r";\s*drop\s+table",
        r"xp_cmdshell",
    ]),
    re.IGNORECASE,
)

TRAVERSAL = re.compile(
    r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|/proc/self/environ)",
    re.IGNORECASE,
)

XSS = re.compile(
    "|".join([
        r"<\s*script",
        r"<\s*img[^>]*\bon\w+\s*=",
        r"\bon(?:error|load|click|mouseover)\s*=",
        r"javascript\s*:",
        r"<\s*svg[^>]*onload",
        r"<\s*iframe",
    ]),
    re.IGNORECASE,
)

SCANNER_AGENT = re.compile(
    r"(?:sqlmap|nikto|nmap|masscan|acunetix|nessus|openvas|dirbuster|gobuster|"
    r"wpscan|hydra|zgrab|nuclei|wfuzz|ffuf|havij)",
    re.IGNORECASE,
)

SENSITIVE = re.compile(
    r"(?:/\.env\b|/\.git(?:/|\?|$)|/\.svn|/\.aws/|/\.ssh/|/phpmyadmin|/pma/|"
    r"/wp-config|/config\.php|/backup\.(?:zip|sql|tar|gz)|/db\.sql|/\.ds_store|"
    r"/server-status|/actuator/env)",
    re.IGNORECASE,
)

LOGIN_PATH = re.compile(
    r"(?:/login|/signin|/sign-in|/wp-login\.php|/xmlrpc\.php|/admin/login|"
    r"/user/login|/account/login|/auth)",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------
# Settings and result types
# --------------------------------------------------------------------------

@dataclass
class Settings:
    """Detection thresholds. The administrator can change these later."""
    brute_force_attempts: int = 10     # failed logins ...
    brute_force_window: int = 300      # ... within this many seconds
    error_spike_count: int = 30        # 404 errors ...
    error_spike_window: int = 120      # ... within this many seconds


@dataclass
class Finding:
    ip: str
    rule_key: str
    name: str
    severity: str
    count: int
    first_seen: datetime
    last_seen: datetime
    evidence: List[str]
    mitre_id: str = ""
    mitre_name: str = ""
    tactic: str = ""
    notes: List[str] = field(default_factory=list)
    points: int = 0

    def to_dict(self) -> dict:
        advice = get_remediation(self.rule_key)
        return {
            "ip": self.ip,
            "rule_key": self.rule_key,
            "name": self.name,
            "severity": self.severity,
            "count": self.count,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "evidence": self.evidence,
            "mitre_id": self.mitre_id,
            "mitre_name": self.mitre_name,
            "tactic": self.tactic,
            "notes": self.notes,
            "points": self.points,
            "what": advice["what"],
            "why": advice["why"],
            "fixes": advice["fixes"],
        }


@dataclass
class IpRisk:
    ip: str
    score: int
    level: str
    request_count: int
    findings: List[Finding]

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "score": self.score,
            "level": self.level,
            "request_count": self.request_count,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanResult:
    total_entries: int
    skipped_lines: int
    unique_ips: int
    start: Optional[datetime]
    end: Optional[datetime]
    findings: List[Finding]
    ip_risks: List[IpRisk]
    attack_summary: List[dict]
    timeline: List[dict]
    status_counts: Dict[str, int]

    def to_dict(self) -> dict:
        return {
            "total_entries": self.total_entries,
            "skipped_lines": self.skipped_lines,
            "unique_ips": self.unique_ips,
            "start": self.start.isoformat() if self.start else None,
            "end": self.end.isoformat() if self.end else None,
            "findings": [f.to_dict() for f in self.findings],
            "ip_risks": [r.to_dict() for r in self.ip_risks],
            "attack_summary": self.attack_summary,
            "timeline": self.timeline,
            "status_counts": self.status_counts,
        }


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _decode(path: str) -> str:
    """URL-decode up to twice, so %252e%252e and %2e%2e both become '..'."""
    text = path
    for _ in range(2):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text


def _max_in_window(times: Sequence[datetime], seconds: int) -> int:
    """Largest number of events that fit inside any window of `seconds`."""
    ordered = sorted(times)
    best = 0
    start = 0
    for end in range(len(ordered)):
        while (ordered[end] - ordered[start]).total_seconds() > seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def _level(score: int) -> str:
    if score >= HIGH_AT:
        return "High"
    if score >= MEDIUM_AT:
        return "Medium"
    return "Low"


def _points(base: int, count: int) -> int:
    """Base points plus one point per extra request, up to 30 extra."""
    return base + min(max(count - 1, 0), 30)


def _trim(line: str, limit: int = 300) -> str:
    return line if len(line) <= limit else line[:limit] + " ..."


@dataclass
class _CustomRule:
    """A validated administrator rule. No code or regex is ever executed.

    kind == "match":     one request matches a field/operator/value condition.
    kind == "threshold": one IP causes `threshold` responses with `status`
                         within `window` seconds (optionally only for paths
                         containing `path_contains`).
    """
    name: str
    severity: str
    kind: str
    field: str = ""
    operator: str = ""
    value: str = ""
    status: int = 0
    threshold: int = 0
    window: int = 0
    path_contains: str = ""


def _compile_custom(rule: dict) -> _CustomRule:
    """Validate an administrator-defined rule using a fixed set of conditions."""
    name = str(rule.get("name", "")).strip()
    if not name or len(name) > 80:
        raise ValueError("A custom rule needs a name of 1 to 80 characters.")
    severity = rule.get("severity", "Medium")
    if severity not in SEVERITY_POINTS:
        raise ValueError("Severity must be Low, Medium, or High.")
    kind = rule.get("type", "match")

    if kind == "match":
        field_name = rule.get("field", "")
        operator = rule.get("operator", "")
        value = str(rule.get("value", "")).strip()
        if field_name not in MATCH_FIELDS:
            raise ValueError("Field must be one of: " + ", ".join(sorted(MATCH_FIELDS)) + ".")
        if operator not in MATCH_OPERATORS:
            raise ValueError("Operator must be one of: " + ", ".join(sorted(MATCH_OPERATORS)) + ".")
        if not value or len(value) > MAX_VALUE_LENGTH:
            raise ValueError(f"Value must be 1 to {MAX_VALUE_LENGTH} characters.")
        return _CustomRule(name, severity, "match", field=field_name,
                           operator=operator, value=value.lower())

    if kind == "threshold":
        try:
            status = int(rule.get("status"))
            threshold = int(rule.get("threshold"))
            window = int(rule.get("window"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Status, threshold and window must be whole numbers.") from exc
        if not 100 <= status <= 599:
            raise ValueError("Status must be a valid HTTP status code (100-599).")
        if not 2 <= threshold <= 100000:
            raise ValueError("Threshold must be between 2 and 100000.")
        if not 1 <= window <= 86400:
            raise ValueError("Window must be between 1 and 86400 seconds.")
        path_contains = str(rule.get("path_contains", "") or "").strip().lower()
        if len(path_contains) > MAX_VALUE_LENGTH:
            raise ValueError(f"Path text must be at most {MAX_VALUE_LENGTH} characters.")
        return _CustomRule(name, severity, "threshold", status=status,
                           threshold=threshold, window=window,
                           path_contains=path_contains)

    raise ValueError("Rule type must be 'match' or 'threshold'.")


def validate_custom_rule(rule: dict) -> None:
    """Raise ValueError with a plain message if the rule is not allowed."""
    _compile_custom(rule)


def _custom_matches(rule: _CustomRule, entry: LogEntry, decoded_path: str) -> bool:
    """Plain, case-insensitive string comparison for a 'match' rule."""
    if rule.field == "path":
        text = decoded_path
    elif rule.field == "agent":
        text = entry.agent
    elif rule.field == "method":
        text = entry.method
    else:
        text = str(entry.status)
    text = text.lower()
    if rule.operator == "contains":
        return rule.value in text
    if rule.operator == "equals":
        return text == rule.value
    if rule.operator == "starts_with":
        return text.startswith(rule.value)
    return text.endswith(rule.value)


def _make_finding(
    ip: str,
    key: str,
    name: str,
    entries: List[LogEntry],
    severity: str,
    base_points: int,
    mitre: Tuple[str, str, str],
    notes: Optional[List[str]] = None,
) -> Finding:
    entries = sorted(entries, key=lambda e: e.time)
    return Finding(
        ip=ip,
        rule_key=key,
        name=name,
        severity=severity,
        count=len(entries),
        first_seen=entries[0].time,
        last_seen=entries[-1].time,
        evidence=[_trim(e.raw) for e in entries[:5]],
        mitre_id=mitre[0],
        mitre_name=mitre[1],
        tactic=mitre[2],
        notes=notes or [],
        points=_points(base_points, len(entries)),
    )


def _status_note(entries: List[LogEntry]) -> Optional[str]:
    ok = sum(1 for e in entries if e.status == 200)
    if ok:
        return (
            f"{ok} of these request(s) got HTTP 200 (the server answered normally). "
            "Check manually whether the attack had any effect."
        )
    return None


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------

def analyze(
    entries: Iterable[LogEntry],
    whitelist: Iterable[str] = (),
    blocklist: Iterable[str] = (),
    custom_rules: Iterable[dict] = (),
    settings: Optional[Settings] = None,
    skipped_lines: int = 0,
) -> ScanResult:
    """Run every detection rule over the entries and build the result."""
    settings = settings or Settings()
    whitelist_set: Set[str] = set(whitelist)
    blocklist_set: Set[str] = set(blocklist)
    customs = [_compile_custom(rule) for rule in custom_rules]

    all_entries = list(entries)
    considered = [e for e in all_entries if e.ip not in whitelist_set]

    # (ip, rule_key, display_name) -> entries that matched
    hits: Dict[Tuple[str, str, str], List[LogEntry]] = defaultdict(list)
    login_failed: Dict[str, List[LogEntry]] = defaultdict(list)
    login_success: Dict[str, List[LogEntry]] = defaultdict(list)
    not_found: Dict[str, List[LogEntry]] = defaultdict(list)
    threshold_hits: Dict[Tuple[str, str], List[LogEntry]] = defaultdict(list)
    extra_attack_lines: Set[int] = set()
    request_counts: Counter = Counter(e.ip for e in considered)

    for e in considered:
        decoded = _decode(e.path)
        bare_path = decoded.split("?", 1)[0]

        def add(key: str) -> None:
            hits[(e.ip, key, RULE_INFO[key].name)].append(e)

        if SQLI.search(decoded):
            add("sql_injection")
        if TRAVERSAL.search(decoded):
            add("path_traversal")
        if XSS.search(decoded):
            add("xss")
        if SENSITIVE.search(decoded):
            add("sensitive_probe")
        if SCANNER_AGENT.search(e.agent):
            add("scanner")
        if e.ip in blocklist_set:
            add("blocked_ip")

        for rule in customs:
            if rule.kind == "match":
                if _custom_matches(rule, e, decoded):
                    hits[(e.ip, "custom", rule.name)].append(e)
            elif e.status == rule.status and (
                not rule.path_contains or rule.path_contains in decoded.lower()
            ):
                threshold_hits[(rule.name, e.ip)].append(e)

        if LOGIN_PATH.search(bare_path):
            if e.status == 401 or (e.status == 403 and e.method == "POST"):
                login_failed[e.ip].append(e)
            elif e.method == "POST" and e.status in (302, 303):
                login_success[e.ip].append(e)

        if e.status == 404:
            not_found[e.ip].append(e)

    findings: List[Finding] = []

    # Pattern-based findings
    for (ip, key, name), matched in hits.items():
        if key == "custom":
            rule = next(r for r in customs if r.name == name)
            findings.append(_make_finding(
                ip, "custom", name, matched, rule.severity,
                SEVERITY_POINTS[rule.severity], ("", "", ""),
            ))
            continue
        info = RULE_INFO[key]
        notes = []
        if key in ("sql_injection", "path_traversal", "xss", "sensitive_probe"):
            note = _status_note(matched)
            if note:
                notes.append(note)
        findings.append(_make_finding(
            ip, key, info.name, matched, info.severity, info.base_points,
            (info.mitre_id, info.mitre_name, info.tactic), notes,
        ))

    # Behaviour over time: brute force
    info = RULE_INFO["brute_force"]
    for ip, failed in login_failed.items():
        if len(failed) < settings.brute_force_attempts:
            continue
        if _max_in_window([e.time for e in failed], settings.brute_force_window) \
                < settings.brute_force_attempts:
            continue
        notes = []
        first_fail = min(e.time for e in failed)
        later_ok = [e for e in login_success.get(ip, []) if e.time >= first_fail]
        if later_ok:
            notes.append(
                "A POST to a login page returned a redirect (HTTP 302/303) after the "
                "failed attempts. This may be a successful login. Check whether that "
                "account was compromised and reset its password."
            )
        findings.append(_make_finding(
            ip, "brute_force", info.name, failed, info.severity, info.base_points,
            (info.mitre_id, info.mitre_name, info.tactic), notes,
        ))

    # Behaviour over time: burst of 404 errors
    info = RULE_INFO["error_spike"]
    for ip, errors in not_found.items():
        if len(errors) < settings.error_spike_count:
            continue
        if _max_in_window([e.time for e in errors], settings.error_spike_window) \
                < settings.error_spike_count:
            continue
        findings.append(_make_finding(
            ip, "error_spike", info.name, errors, info.severity, info.base_points,
            (info.mitre_id, info.mitre_name, info.tactic),
        ))

    # Custom threshold rules, for example: 20 responses with status 404 in 60 seconds
    for (rule_name, ip), matched in threshold_hits.items():
        rule = next(r for r in customs if r.name == rule_name)
        if len(matched) < rule.threshold:
            continue
        if _max_in_window([e.time for e in matched], rule.window) < rule.threshold:
            continue
        findings.append(_make_finding(
            ip, "custom", rule.name, matched, rule.severity,
            SEVERITY_POINTS[rule.severity], ("", "", ""),
        ))
        extra_attack_lines.update(e.line_no for e in matched)

    # Risk score per IP
    by_ip: Dict[str, List[Finding]] = defaultdict(list)
    for f in findings:
        by_ip[f.ip].append(f)

    ip_risks: List[IpRisk] = []
    for ip, ip_findings in by_ip.items():
        score = min(100, sum(f.points for f in ip_findings))
        ip_findings.sort(key=lambda f: -f.points)
        ip_risks.append(IpRisk(ip, score, _level(score), request_counts[ip], ip_findings))
    ip_risks.sort(key=lambda r: (-r.score, r.ip))
    findings.sort(key=lambda f: (-f.points, f.ip, f.rule_key))

    # Which log lines are part of an attack (for the timeline chart)
    attack_lines: Set[int] = set(extra_attack_lines)
    for matched in hits.values():
        attack_lines.update(e.line_no for e in matched)
    for group in (login_failed,):
        for ip, failed in group.items():
            if any(f.ip == ip and f.rule_key == "brute_force" for f in findings):
                attack_lines.update(e.line_no for e in failed)
    for ip, errors in not_found.items():
        if any(f.ip == ip and f.rule_key == "error_spike" for f in findings):
            attack_lines.update(e.line_no for e in errors)

    # Summary per attack type
    totals: Dict[str, dict] = {}
    for f in findings:
        item = totals.setdefault(
            f.name, {"key": f.rule_key, "name": f.name, "findings": 0, "hits": 0,
                     "ips": set()}
        )
        item["findings"] += 1
        item["hits"] += f.count
        item["ips"].add(f.ip)
    attack_summary = [
        {"key": v["key"], "name": v["name"], "findings": v["findings"],
         "hits": v["hits"], "unique_ips": len(v["ips"])}
        for v in sorted(totals.values(), key=lambda v: -v["hits"])
    ]

    # Timeline: requests and attack requests per time bucket
    start = min((e.time for e in all_entries), default=None)
    end = max((e.time for e in all_entries), default=None)
    timeline: List[dict] = []
    if start and end:
        span_hours = (end - start).total_seconds() / 3600
        bucket_minutes = 10 if span_hours <= 6 else 60
        buckets: Dict[str, dict] = {}
        for e in considered:
            minute = (e.time.minute // bucket_minutes) * bucket_minutes if bucket_minutes < 60 else 0
            label = e.time.replace(minute=minute, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M")
            b = buckets.setdefault(label, {"label": label, "requests": 0, "attacks": 0})
            b["requests"] += 1
            if e.line_no in attack_lines:
                b["attacks"] += 1
        timeline = [buckets[k] for k in sorted(buckets)]

    status_counts = Counter(f"{e.status // 100}xx" for e in all_entries)

    return ScanResult(
        total_entries=len(all_entries),
        skipped_lines=skipped_lines,
        unique_ips=len({e.ip for e in all_entries}),
        start=start,
        end=end,
        findings=findings,
        ip_risks=ip_risks,
        attack_summary=attack_summary,
        timeline=timeline,
        status_counts=dict(sorted(status_counts.items())),
    )
