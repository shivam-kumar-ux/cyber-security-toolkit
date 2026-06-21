"""
phishing_analyser.py
---------------------
Module 3: Phishing Email Header Analyser. Parses raw email header text
and runs 10 red-flag checks to produce a 0-100 phishing risk score with
a plain-English explanation for each flag detected.

Syllabus Connection: Week 4 - Social Engineering, Email Security
CIA Triad: Confidentiality, Integrity (protects against credential theft
            and malicious payloads delivered via phishing)
Requirements implemented: FR-3.1 through FR-3.6, NFR-5, NFR-6

Ethical note: This analyser must only be used on emails sent TO the
user. Analysing intercepted email is illegal under IT Act 2000
Section 66B (see Section 14 of the project plan).

Usage:
    from modules.phishing_analyser import analyse_headers
    result = analyse_headers(raw_header_text)

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import re
import email
from email import policy
from email.parser import Parser
from datetime import datetime

URGENCY_KEYWORDS = [
    "urgent", "verify immediately", "account suspended", "act now",
    "immediate action", "your account will be closed", "click here now",
    "limited time", "confirm your identity", "unusual activity",
    "suspended", "locked", "expire", "final notice",
]

SUSPICIOUS_MAILERS = [
    "phpmailer", "mass mailer", "mailbomber", "bulkmail", "sendblaster",
    "spambot", "quickmail",
]


def _parse_headers(raw_text):
    """
    Parse raw header text into a Python email.message object.

    Args:
        raw_text (str): Raw multi-line header text pasted by the user.

    Returns:
        email.message.Message: Parsed message with header access.
    """
    return Parser(policy=policy.default).parsestr(raw_text)


def _get_domain(address):
    """
    Extract the domain portion from an email address string.

    Args:
        address (str): An email address or header value containing one,
                         e.g. 'Name <user@example.com>'.

    Returns:
        str or None: Lower-cased domain, or None if not found.
    """
    if not address:
        return None
    match = re.search(r"@([\w.-]+)", address)
    return match.group(1).lower() if match else None


def _flag_1_from_replyto_mismatch(msg):
    """Flag 1: From domain vs Reply-To domain mismatch (20 points)."""
    from_domain = _get_domain(msg.get("From", ""))
    reply_to = msg.get("Reply-To")
    if not reply_to:
        return None
    reply_domain = _get_domain(reply_to)
    if from_domain and reply_domain and from_domain != reply_domain:
        return {
            "points": 20,
            "message": (f"The 'From' address domain ({from_domain}) does not match "
                        f"the 'Reply-To' domain ({reply_domain}). Replies would go "
                        f"to a different organisation than the sender claims to be.")
        }
    return None


def _flag_2_spf_fail(msg):
    """Flag 2: SPF check failure (15 points)."""
    received_spf = msg.get("Received-SPF", "").lower().strip()
    auth_results = msg.get("Authentication-Results", "").lower()

    # Authentication-Results uses the 'spf=fail' / 'spf=softfail' format.
    # Received-SPF typically starts directly with the result word itself
    # (e.g. "fail (example.com: ...)") rather than repeating 'spf='.
    spf_failed = (
        "spf=fail" in auth_results
        or "spf=softfail" in auth_results
        or received_spf.startswith("fail")
        or received_spf.startswith("softfail")
    )

    if spf_failed:
        return {
            "points": 15,
            "message": ("SPF (Sender Policy Framework) check failed. This means the "
                        "sending server is not authorised to send mail for this domain "
                        "- a strong sign of spoofing.")
        }
    return None


def _flag_3_dkim_absent(msg):
    """Flag 3: DKIM signature absent (10 points)."""
    if not msg.get("DKIM-Signature"):
        return {
            "points": 10,
            "message": ("No DKIM (DomainKeys Identified Mail) signature found. "
                        "Legitimate organisations usually sign their emails "
                        "cryptographically to prove they were not altered in transit.")
        }
    return None


def _flag_4_dmarc_fail(msg):
    """Flag 4: DMARC policy failure (15 points)."""
    auth_results = msg.get("Authentication-Results", "").lower()
    if "dmarc=fail" in auth_results:
        return {
            "points": 15,
            "message": ("DMARC (Domain-based Message Authentication) check failed. "
                        "The email failed the domain owner's own authentication policy.")
        }
    return None


def _flag_5_suspicious_mailer(msg):
    """Flag 5: Suspicious X-Mailer (10 points)."""
    mailer = msg.get("X-Mailer", "").lower()
    if not mailer:
        return None
    for tool in SUSPICIOUS_MAILERS:
        if tool in mailer:
            return {
                "points": 10,
                "message": (f"The 'X-Mailer' header shows '{msg.get('X-Mailer')}', "
                            f"a tool commonly used for bulk/mass email campaigns "
                            f"rather than personal or corporate mail clients.")
            }
    return None


def _flag_6_unusual_timezone(msg):
    """Flag 6: Unusual sending timezone (5 points)."""
    date_header = msg.get("Date", "")
    if not date_header:
        return None
    match = re.search(r"([+-]\d{4})\s*$", date_header.strip())
    if not match:
        return None
    offset = match.group(1)
    # Flag offsets far from common business regions as a soft heuristic
    extreme_offsets = ["+0000", "-1200", "+1400", "-1100"]
    if offset in extreme_offsets:
        return {
            "points": 5,
            "message": (f"The email's timestamp uses timezone offset {offset}, "
                        f"which is unusual and worth a second look if it does not "
                        f"match where the sender claims to be located.")
        }
    return None


def _flag_7_returnpath_mismatch(msg):
    """Flag 7: Return-Path differs from From (10 points)."""
    from_domain = _get_domain(msg.get("From", ""))
    return_path = msg.get("Return-Path", "")
    return_domain = _get_domain(return_path)
    if from_domain and return_domain and from_domain != return_domain:
        return {
            "points": 10,
            "message": (f"The 'Return-Path' domain ({return_domain}) does not match "
                        f"the 'From' domain ({from_domain}). Bounce messages and "
                        f"delivery failures would go somewhere unexpected.")
        }
    return None


def _flag_8_excessive_hops(msg):
    """Flag 8: Multiple Received hops through unknown relays (5 points)."""
    received_headers = msg.get_all("Received", [])
    if len(received_headers) > 4:
        return {
            "points": 5,
            "message": (f"The email passed through {len(received_headers)} mail "
                        f"servers ('Received' headers) before reaching you - more "
                        f"hops than a typical direct delivery, which can indicate "
                        f"relaying through unknown or compromised servers.")
        }
    return None


def _flag_9_urgency_keywords(msg):
    """Flag 9: Urgency keywords in Subject (5 points)."""
    subject = msg.get("Subject", "").lower()
    if not subject:
        return None
    matched = [kw for kw in URGENCY_KEYWORDS if kw in subject]
    if matched:
        return {
            "points": 5,
            "message": (f"The subject line uses urgency/pressure language "
                        f"(e.g. \"{matched[0]}\"). Phishing emails often create "
                        f"false urgency to make you act before thinking.")
        }
    return None


def _flag_10_ip_domain_mismatch(msg):
    """Flag 10: Mismatched originating IP vs claimed domain (5 points) - heuristic."""
    received_headers = msg.get_all("Received", [])
    from_domain = _get_domain(msg.get("From", ""))
    if not received_headers or not from_domain:
        return None

    first_hop = received_headers[-1]  # earliest hop is last in the list
    ip_match = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", first_hop)
    domain_in_hop = re.search(r"from\s+([\w.-]+)", first_hop, re.IGNORECASE)

    if ip_match and domain_in_hop:
        hop_domain = domain_in_hop.group(1).lower()
        if from_domain not in hop_domain and hop_domain not in from_domain:
            return {
                "points": 5,
                "message": (f"The originating server in the first 'Received' header "
                            f"('{hop_domain}') does not obviously match the claimed "
                            f"sender domain ('{from_domain}'). This can indicate "
                            f"spoofing, though shared hosting can also cause this.")
            }
    return None


# Ordered list of all 10 checks (FR-3.3) - matches Section 7b of the
# project plan exactly, including point values.
RED_FLAG_CHECKS = [
    ("From/Reply-To domain mismatch", _flag_1_from_replyto_mismatch),
    ("SPF check failure", _flag_2_spf_fail),
    ("DKIM signature absent", _flag_3_dkim_absent),
    ("DMARC policy failure", _flag_4_dmarc_fail),
    ("Suspicious X-Mailer", _flag_5_suspicious_mailer),
    ("Unusual sending timezone", _flag_6_unusual_timezone),
    ("Return-Path differs from From", _flag_7_returnpath_mismatch),
    ("Excessive/unknown relay hops", _flag_8_excessive_hops),
    ("Urgency keywords in Subject", _flag_9_urgency_keywords),
    ("Originating IP vs domain mismatch", _flag_10_ip_domain_mismatch),
]


def get_risk_level(score):
    """
    Convert a numeric phishing risk score into a risk level (FR-3.4).

    Args:
        score (int): Risk score from 0-100.

    Returns:
        str: One of SAFE / LOW RISK / SUSPICIOUS / HIGH RISK / PHISHING.

    Example:
        >>> get_risk_level(15)
        'SAFE'
    """
    if score <= 20:
        return "SAFE"
    if score <= 40:
        return "LOW RISK"
    if score <= 60:
        return "SUSPICIOUS"
    if score <= 80:
        return "HIGH RISK"
    return "PHISHING"


def analyse_headers(raw_text):
    """
    Parse and analyse raw email header text, running all 10 red-flag
    checks and producing a risk score and plain-English report
    (FR-3.1 through FR-3.5).

    Args:
        raw_text (str): Raw multi-line email header text.

    Returns:
        dict: {
            'error': str or None,
            'score': int,
            'risk_level': str,
            'parsed_fields': dict,
            'flags_triggered': list of dict,
            'flags_checked': int,
        }

    Example:
        >>> result = analyse_headers("")
        >>> result['error'] is not None
        True
    """
    if not raw_text or not raw_text.strip():
        return {
            "error": "No header data provided. Please paste email header text.",
            "score": 0,
            "risk_level": "N/A",
            "parsed_fields": {},
            "flags_triggered": [],
            "flags_checked": 0,
        }

    try:
        msg = _parse_headers(raw_text)
    except Exception:
        return {
            "error": "Could not parse the header text. Please check the format and try again.",
            "score": 0,
            "risk_level": "N/A",
            "parsed_fields": {},
            "flags_triggered": [],
            "flags_checked": 0,
        }

    parsed_fields = {
        "From": msg.get("From", "(not present)"),
        "Reply-To": msg.get("Reply-To", "(not present)"),
        "Return-Path": msg.get("Return-Path", "(not present)"),
        "Subject": msg.get("Subject", "(not present)"),
        "Date": msg.get("Date", "(not present)"),
        "X-Mailer": msg.get("X-Mailer", "(not present)"),
        "Received hop count": str(len(msg.get_all("Received", []))),
    }

    flags_triggered = []
    total_score = 0
    for name, check_fn in RED_FLAG_CHECKS:
        result = check_fn(msg)
        if result:
            flags_triggered.append({"flag": name, **result})
            total_score += result["points"]

    score = min(100, total_score)

    return {
        "error": None,
        "score": score,
        "risk_level": get_risk_level(score),
        "parsed_fields": parsed_fields,
        "flags_triggered": flags_triggered,
        "flags_checked": len(RED_FLAG_CHECKS),
    }


def format_report(raw_text, result):
    """
    Format an analysis result into a human-readable report suitable
    for saving to disk (FR-3.6).

    Args:
        raw_text (str): The original raw header text analysed.
        result (dict): Output from analyse_headers().

    Returns:
        str: Formatted plain-text report.
    """
    lines = []
    lines.append("=" * 70)
    lines.append("PHISHING EMAIL HEADER ANALYSIS REPORT")
    lines.append("=" * 70)
    lines.append(f"Generated: {datetime.now().isoformat(timespec='seconds')}")
    lines.append("")
    lines.append(f"RISK SCORE: {result['score']}/100")
    lines.append(f"RISK LEVEL: {result['risk_level']}")
    lines.append("")
    lines.append("-" * 70)
    lines.append("PARSED HEADER FIELDS")
    lines.append("-" * 70)
    for key, value in result["parsed_fields"].items():
        lines.append(f"{key}: {value}")
    lines.append("")
    lines.append("-" * 70)
    lines.append(f"RED FLAGS DETECTED ({len(result['flags_triggered'])} of {result['flags_checked']} checks)")
    lines.append("-" * 70)
    if result["flags_triggered"]:
        for flag in result["flags_triggered"]:
            lines.append(f"\n[+{flag['points']} pts] {flag['flag']}")
            lines.append(f"  -> {flag['message']}")
    else:
        lines.append("No red flags detected in this email's headers.")
    lines.append("")
    lines.append("-" * 70)
    lines.append("NOTE: Even a SAFE score does not guarantee legitimacy. Always")
    lines.append("verify unexpected requests through a known, trusted channel.")
    lines.append("-" * 70)
    return "\n".join(lines)
