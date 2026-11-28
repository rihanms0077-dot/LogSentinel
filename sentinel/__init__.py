"""LogSentinel detection engine: parse web server logs and detect attacks."""

from .parser import LogEntry, parse_lines, parse_file
from .detector import analyze, Settings, ScanResult, Finding, validate_custom_rule

__all__ = [
    "LogEntry",
    "parse_lines",
    "parse_file",
    "analyze",
    "Settings",
    "ScanResult",
    "Finding",
    "validate_custom_rule",
]
