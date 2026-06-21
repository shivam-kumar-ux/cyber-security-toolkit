"""
dictionary_attack.py
---------------------
Module 1 (sub-component): Checks a password against a local wordlist
of common passwords to flag dictionary-attack vulnerability.

Syllabus Connection: Week 1 - CIA Triad (Confidentiality), Common attack vectors
CIA Triad: Confidentiality
Requirements implemented: FR-1.4

Ethical note: This wordlist check only ever compares a password the
user themselves typed against a local file. It must never be pointed
at credentials belonging to someone else (see Section 14, IT Act 2000
Section 66).

Usage:
    from modules.dictionary_attack import check_wordlist
    result = check_wordlist("password123")

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os

DEFAULT_WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "wordlist.txt",
)


def _load_wordlist(path=DEFAULT_WORDLIST_PATH):
    """
    Load the wordlist file into a set for fast lookup.

    Args:
        path (str): Path to the wordlist text file.

    Returns:
        set: Lower-cased set of common passwords. Empty set if the
              file is missing (handled gracefully per NFR-8).
    """
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return {line.strip().lower() for line in f if line.strip()}


def check_wordlist(password, path=DEFAULT_WORDLIST_PATH):
    """
    Check whether a password (or a simple variant of it) appears in the
    common-password wordlist (FR-1.4).

    Args:
        password (str): The plaintext password to check. Never logged
                          or written to disk (NFR-6).
        path (str): Path to the wordlist file (defaults to data/wordlist.txt).

    Returns:
        dict: {
            'found': bool,
            'wordlist_loaded': bool,
            'wordlist_size': int,
            'matched_entry': str or None,
        }

    Example:
        >>> result = check_wordlist("qwerty")
        >>> result['wordlist_loaded']
        True
    """
    wordlist = _load_wordlist(path)

    if not wordlist:
        return {
            "found": False,
            "wordlist_loaded": False,
            "wordlist_size": 0,
            "matched_entry": None,
        }

    if not password:
        return {
            "found": False,
            "wordlist_loaded": True,
            "wordlist_size": len(wordlist),
            "matched_entry": None,
        }

    lowered = password.lower()

    # Direct match
    if lowered in wordlist:
        return {
            "found": True,
            "wordlist_loaded": True,
            "wordlist_size": len(wordlist),
            "matched_entry": lowered,
        }

    # Strip trailing digits (a common weak variant, e.g. "password123")
    stripped = lowered.rstrip("0123456789")
    if stripped and stripped != lowered and stripped in wordlist:
        return {
            "found": True,
            "wordlist_loaded": True,
            "wordlist_size": len(wordlist),
            "matched_entry": stripped,
        }

    return {
        "found": False,
        "wordlist_loaded": True,
        "wordlist_size": len(wordlist),
        "matched_entry": None,
    }
