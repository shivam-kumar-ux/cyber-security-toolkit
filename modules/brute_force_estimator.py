"""
brute_force_estimator.py
-------------------------
Module 1 (sub-component): Estimates brute-force crack time for a
password under three real-world attack scenarios.

Syllabus Connection: Week 1 - CIA Triad (Confidentiality), Cryptography basics
CIA Triad: Confidentiality
Requirements implemented: FR-1.3

Usage:
    from modules.brute_force_estimator import estimate_crack_times
    times = estimate_crack_times("MyP@ssw0rd")

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import re

# Guesses-per-second for each attack scenario (FR-1.3).
# These are widely-cited education-level approximations, not exact
# hardware benchmarks.
ATTACK_SPEEDS = {
    "online_attack": 10,              # rate-limited online login attempt (~10/sec)
    "fast_gpu_md5": 50_000_000_000,    # offline fast hash (MD5) on modern GPU (~50 billion/sec)
    "slow_hash_bcrypt": 12,            # offline slow hash (bcrypt, cost factor ~12) (~12/sec)
}


def _charset_size(password):
    """
    Estimate the size of the character set used in the password.

    Args:
        password (str): The password to evaluate.

    Returns:
        int: Estimated alphabet size (number of possible characters per position).
    """
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        size += 32  # common symbol set
    return max(size, 1)


def _format_duration(seconds):
    """
    Convert a number of seconds into a human-readable duration string
    (NFR-5: beginner-readable, no raw scientific notation).

    Args:
        seconds (float): Duration in seconds.

    Returns:
        str: Human-readable duration, e.g. '3 hours', '2.5 million years'.

    Example:
        >>> _format_duration(90)
        '1.5 minutes'
    """
    if seconds < 1:
        return "Less than 1 second"

    units = [
        ("second", 1),
        ("minute", 60),
        ("hour", 3600),
        ("day", 86400),
        ("month", 2_592_000),
        ("year", 31_536_000),
    ]

    # Walk down from years to find the best-fitting unit
    for name, size in reversed(units):
        if seconds >= size:
            value = seconds / size
            if value >= 1_000_000_000_000:
                return f"{value:,.0f} {name}s (longer than the age of the universe)"
            if value >= 1_000_000:
                return f"{value/1_000_000:,.1f} million {name}s"
            if value >= 1_000:
                return f"{value:,.0f} {name}s"
            return f"{value:,.1f} {name}s"

    return "Less than 1 second"


def estimate_crack_times(password):
    """
    Estimate brute-force crack time under 3 scenarios (FR-1.3):
    online attack, fast GPU (MD5), and slow hash (bcrypt).

    Args:
        password (str): The plaintext password to evaluate. Never logged
                          or written to disk (NFR-6).

    Returns:
        dict: {
            'charset_size': int,
            'combinations': int,
            'online_attack': str,
            'fast_gpu_md5': str,
            'slow_hash_bcrypt': str,
        }

    Example:
        >>> result = estimate_crack_times("abc")
        >>> 'online_attack' in result
        True
    """
    if not password:
        return {
            "charset_size": 0,
            "combinations": 0,
            "online_attack": "N/A",
            "fast_gpu_md5": "N/A",
            "slow_hash_bcrypt": "N/A",
        }

    charset = _charset_size(password)
    # Average crack time assumes attacker finds it halfway through the
    # search space on average.
    combinations = charset ** len(password)
    avg_attempts = combinations / 2

    results = {"charset_size": charset, "combinations": combinations}
    for scenario, speed in ATTACK_SPEEDS.items():
        seconds = avg_attempts / speed
        results[scenario] = _format_duration(seconds)

    return results
