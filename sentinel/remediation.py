"""Knowledge base: what each attack is, why it matters, and how to fix it.

The advice follows common secure-development guidance (for example OWASP
cheat sheets). It is general advice, not a custom audit of one server.
"""

REMEDIATION = {
    "brute_force": {
        "title": "Brute-force login attack",
        "what": (
            "One IP address made many failed login attempts in a short time, "
            "which is how password-guessing tools behave."
        ),
        "why": (
            "If one guess succeeds, the attacker gets into a real account. "
            "Weak or reused passwords make this much more likely."
        ),
        "fixes": [
            "Limit login attempts per IP and per account (rate limiting).",
            "Temporarily lock an account after repeated failures, and alert its owner.",
            "Turn on two-factor authentication for important accounts.",
            "Block the offending IP address at the firewall or with a tool such as fail2ban.",
            "Check the logs for a successful login from the same IP after the failures; "
            "if there is one, reset that account's password.",
        ],
    },
    "sql_injection": {
        "title": "SQL injection attempt",
        "what": (
            "Requests contained SQL commands such as UNION SELECT or OR 1=1 "
            "inside URLs or parameters, trying to trick the database."
        ),
        "why": (
            "A successful injection can leak or change database contents, "
            "including usernames and passwords."
        ),
        "fixes": [
            "Use parameterised queries (prepared statements) everywhere; never build SQL by joining strings.",
            "Validate and limit user input, and show generic error messages to users.",
            "Give the database account only the permissions the application needs.",
            "Keep the application and its libraries up to date.",
            "Consider a web application firewall (WAF) as an extra layer.",
        ],
    },
    "path_traversal": {
        "title": "Directory traversal attempt",
        "what": (
            "Requests used ../ sequences or system file names such as /etc/passwd "
            "to try to read files outside the website folder."
        ),
        "why": "A successful attempt can expose configuration files, passwords, and source code.",
        "fixes": [
            "Never use user input directly in file paths; map user choices to a fixed list of allowed files.",
            "Normalise paths and reject any that leave the allowed folder.",
            "Run the web server with a low-privilege account that cannot read system files.",
            "Keep server software updated, because old versions have known traversal bugs.",
        ],
    },
    "xss": {
        "title": "Cross-site scripting (XSS) attempt",
        "what": (
            "Requests contained script tags or event handlers such as <script> or "
            "onerror= that try to run JavaScript in other users' browsers."
        ),
        "why": "XSS can steal session cookies, change page content, or redirect users to fake pages.",
        "fixes": [
            "Encode all user-supplied data before showing it in a page (output encoding).",
            "Add a Content-Security-Policy header to restrict which scripts can run.",
            "Mark session cookies HttpOnly and Secure.",
            "Validate input on the server, not only in the browser.",
        ],
    },
    "scanner": {
        "title": "Automated vulnerability scanner",
        "what": (
            "The user agent matched a known security-scanning tool "
            "(for example sqlmap, nikto, or nmap)."
        ),
        "why": (
            "Scanners look for weak spots. The scan itself is usually harmless, "
            "but it often comes before a real attack."
        ),
        "fixes": [
            "Rate-limit requests from a single source.",
            "Block known scanner user agents and the scanning IP address.",
            "Make sure no admin pages, backups, or test files are publicly reachable.",
            "Review the findings from the same IP for follow-up attacks.",
        ],
    },
    "sensitive_probe": {
        "title": "Probe for sensitive files",
        "what": (
            "Requests asked for files such as /.env, /.git/config, backups, or "
            "admin tools that should never be public."
        ),
        "why": "These files often contain passwords, API keys, or source code.",
        "fixes": [
            "Make sure these files are not stored in the web root.",
            "Deny access to hidden files and folders (such as .env and .git) in the server settings.",
            "Rotate any passwords or keys that may have been exposed.",
            "Remove unused admin tools, or restrict them by IP address or login.",
        ],
    },
    "error_spike": {
        "title": "Burst of 'not found' errors (directory guessing)",
        "what": (
            "One IP address caused many 404 errors in a very short time, "
            "which is typical of tools guessing hidden page names."
        ),
        "why": "The attacker is mapping your site to find pages that are exposed or vulnerable.",
        "fixes": [
            "Rate-limit requests and temporarily block the IP address.",
            "Remove or protect any pages that were guessed successfully.",
            "Do not reveal detailed information in error pages.",
        ],
    },
    "blocked_ip": {
        "title": "Request from a blocklisted IP",
        "what": "An IP address on your blocklist still sent requests to the server.",
        "why": "It may be a known attacker returning, or the blocklist is not enforced at the firewall.",
        "fixes": [
            "Enforce the blocklist at the firewall or web server, not only in this tool.",
            "Review what the IP requested and whether any request succeeded.",
        ],
    },
    "custom": {
        "title": "Custom rule match",
        "what": "A request matched a rule added by an administrator.",
        "why": "Depends on the rule. Review the evidence lines.",
        "fixes": [
            "Review the matching requests and decide whether to block the source.",
        ],
    },
}


def get_remediation(rule_key: str) -> dict:
    """Return the advice for a rule key (custom rules share one entry)."""
    return REMEDIATION.get(rule_key, REMEDIATION["custom"])
