"""Group findings into incidents: one attack story per source IP."""

from datetime import datetime

from sentinel.detector import HIGH_AT, MEDIUM_AT

# Which stage of an attack each rule belongs to, in the usual order.
PHASE_OF = {
    "scanner": "Reconnaissance",
    "sensitive_probe": "Reconnaissance",
    "error_spike": "Reconnaissance",
    "brute_force": "Credential attack",
    "sql_injection": "Exploitation attempt",
    "path_traversal": "Exploitation attempt",
    "xss": "Exploitation attempt",
    "blocked_ip": "Known bad source",
    "custom": "Custom rule",
}


def _when(text: str):
    try:
        return datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return datetime.min


def _level(score: int) -> str:
    return "High" if score >= HIGH_AT else "Medium" if score >= MEDIUM_AT else "Low"


def _span(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} seconds"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min"


def build_incidents(findings) -> list:
    """Return incidents, riskiest first. Findings marked false positive are
    left out of the story and the score; an IP with only dismissed findings is
    returned as a dismissed incident."""
    by_ip = {}
    for f in findings:
        by_ip.setdefault(f.ip, []).append(f)

    incidents = []
    for ip, items in by_ip.items():
        live = [f for f in items if f.status != "false_positive"]
        dismissed = [f for f in items if f.status == "false_positive"]
        timeline = sorted(live, key=lambda f: _when(f.first_seen))
        score = min(100, sum(f.points for f in live))
        phases = []
        for f in timeline:
            phase = PHASE_OF.get(f.rule_key, "Other")
            if phase not in phases:
                phases.append(phase)

        start = _when(timeline[0].first_seen) if timeline else None
        end = max((_when(f.last_seen) for f in timeline), default=None)
        duration = _span((end - start).total_seconds()) if start and end else ""

        compromise = any("may be a successful login" in n
                         for f in timeline for n in f.notes)
        steps = [f"{f.name} ({f.count} request{'s' if f.count != 1 else ''})"
                 for f in timeline]
        if timeline:
            story = (f"{ip} was active for about {duration}. In order: "
                     + ", then ".join(steps) + ".")
        else:
            story = f"Every finding for {ip} was marked as a false positive."

        incidents.append({
            "ip": ip,
            "score": score,
            "level": _level(score) if timeline else "Dismissed",
            "multi_stage": len(phases) >= 2,
            "phases": phases,
            "timeline": timeline,
            "dismissed": dismissed,
            "duration": duration,
            "story": story,
            "possible_compromise": compromise,
            "start": timeline[0].first_seen if timeline else None,
        })

    incidents.sort(key=lambda i: (i["level"] == "Dismissed", -i["score"], i["ip"]))
    return incidents
