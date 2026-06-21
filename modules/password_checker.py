"""
password_checker.py
--------------------
Module 1 (core): Scores password strength from 0-100 based on length,
character variety, common patterns, and repetition. Produces a plain-
English verdict.

Syllabus Connection: Week 1 - CIA Triad (Confidentiality), Authentication
CIA Triad: Confidentiality
Requirements implemented: FR-1.1, FR-1.2, FR-1.6, NFR-5, NFR-6

Usage:
    from modules.password_checker import score_password
    result = score_password("MyP@ssw0rd")

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import re
import secrets
import string

# Common weak patterns checked independently of the wordlist (FR-1.2)
COMMON_PATTERNS = [
    r"^[0-9]+$",                 # all digits
    r"^(password|letmein|admin|welcome|qwerty|iloveyou)$",  # bare common words (case-insensitive)
    r"(.)\1{2,}",                 # 3+ repeated characters in a row
    r"(012|123|234|345|456|567|678|789|890)",   # ascending digit sequences
    r"(987|876|765|654|543|432|321|210)",       # descending digit sequences
    r"(abc|bcd|cde|def|qwe|wer|asd|sdf|zxc)",    # keyboard / alphabet runs
]


def _length_score(password):
    """
    Score contribution from password length (max 30 points).

    Args:
        password (str): The password to evaluate.

    Returns:
        int: Points awarded for length.
    """
    length = len(password)
    if length == 0:
        return 0
    if length < 8:
        return 5
    if length < 10:
        return 15
    if length < 12:
        return 22
    if length < 16:
        return 27
    return 30


def _variety_score(password):
    """
    Score contribution from character variety: uppercase, lowercase,
    digits, symbols (max 40 points, 10 each).

    Args:
        password (str): The password to evaluate.

    Returns:
        tuple: (points (int), details (dict of bool per category))
    """
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    points = sum(10 for flag in (has_lower, has_upper, has_digit, has_symbol) if flag)
    details = {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "digits": has_digit,
        "symbols": has_symbol,
    }
    return points, details


def _pattern_penalty(password):
    """
    Detect common weak patterns and repeated characters (FR-1.2).
    An exact match against a well-known bare password word carries a
    much heavier penalty, since such passwords are cracked instantly.

    Args:
        password (str): The password to evaluate.

    Returns:
        tuple: (penalty (int), matched_patterns (list of str))
    """
    penalty = 0
    matched = []

    bare_word_pattern = r"^(password|letmein|admin|welcome|qwerty|iloveyou)$"
    if re.search(bare_word_pattern, password, re.IGNORECASE):
        penalty += 30
        matched.append(bare_word_pattern)

    # Single character repeated for the entire password (e.g. "aaaaaaaa")
    # is trivially crackable regardless of length - penalise heavily.
    if len(set(password)) == 1 and len(password) > 1:
        penalty += 35
        matched.append("single_char_repeated")

    for pattern in COMMON_PATTERNS[2:]:
        if re.search(pattern, password, re.IGNORECASE):
            penalty += 12
            matched.append(pattern)

    # All-digits is also a strong weakness signal on its own
    if re.search(COMMON_PATTERNS[0], password):
        penalty += 12
        matched.append(COMMON_PATTERNS[0])

    return min(penalty, 50), matched


def _bonus_score(password, variety_details):
    """
    Award a small bonus for length + full variety combined (max 20 points),
    so genuinely strong long/varied passwords can reach the STRONG range
    without automatically tipping into VERY STRONG.

    Args:
        password (str): The password to evaluate.
        variety_details (dict): Output from _variety_score.

    Returns:
        int: Bonus points.
    """
    variety_count = sum(variety_details.values())
    bonus = 0
    if len(password) >= 12 and variety_count >= 3:
        bonus += 10
    if len(password) >= 16 and variety_count == 4:
        bonus += 10
    return bonus


def get_verdict(score):
    """
    Convert a numeric score into a plain-English verdict (FR-1.6).

    Args:
        score (int): Password score from 0-100.

    Returns:
        str: One of VERY WEAK / WEAK / MODERATE / STRONG / VERY STRONG.

    Example:
        >>> get_verdict(85)
        'VERY STRONG'
    """
    if score < 20:
        return "VERY WEAK"
    if score < 40:
        return "WEAK"
    if score < 60:
        return "MODERATE"
    if score < 80:
        return "STRONG"
    return "VERY STRONG"


def score_password(password):
    """
    Compute a full strength analysis for a password (FR-1.1, FR-1.2).

    Args:
        password (str): The plaintext password to evaluate. Never logged
                          or written to disk (NFR-6).

    Returns:
        dict: {
            'score': int (0-100),
            'verdict': str,
            'length': int,
            'variety': dict,
            'matched_weak_patterns': list,
            'feedback': list of str (plain-English suggestions)
        }

    Example:
        >>> result = score_password("password")
        >>> result['verdict']
        'VERY WEAK'
    """
    if not password:
        return {
            "score": 0,
            "verdict": "N/A",
            "length": 0,
            "variety": {},
            "matched_weak_patterns": [],
            "feedback": ["No password entered. Please type a password to analyse."],
            "error": True,
        }

    length_pts = _length_score(password)
    variety_pts, variety_details = _variety_score(password)
    pattern_penalty, matched_patterns = _pattern_penalty(password)
    bonus_pts = _bonus_score(password, variety_details)

    raw_score = length_pts + variety_pts + bonus_pts - pattern_penalty
    score = max(0, min(100, raw_score))

    feedback = _build_feedback(password, variety_details, matched_patterns)

    return {
        "score": score,
        "verdict": get_verdict(score),
        "length": len(password),
        "variety": variety_details,
        "matched_weak_patterns": matched_patterns,
        "feedback": feedback,
        "error": False,
    }


def _build_feedback(password, variety_details, matched_patterns):
    """
    Build a plain-English list of suggestions to improve the password
    (NFR-5: beginner-readable output, no jargon).

    Args:
        password (str): The password being analysed.
        variety_details (dict): Character variety flags.
        matched_patterns (list): Weak patterns that were matched.

    Returns:
        list of str: Actionable suggestions.
    """
    tips = []
    if len(password) < 12:
        tips.append("Make it longer - aim for at least 12 characters.")
    if not variety_details.get("uppercase"):
        tips.append("Add at least one uppercase letter (A-Z).")
    if not variety_details.get("lowercase"):
        tips.append("Add at least one lowercase letter (a-z).")
    if not variety_details.get("digits"):
        tips.append("Add at least one number (0-9).")
    if not variety_details.get("symbols"):
        tips.append("Add at least one symbol (e.g. ! @ # $ %).")
    if matched_patterns:
        tips.append("Avoid predictable patterns like '123', 'abc', or repeated characters.")
    if not tips:
        tips.append("Great password! No major weaknesses detected.")
    return tips


def generate_password(length=16, use_upper=True, use_lower=True,
                       use_digits=True, use_symbols=True):

    """
    Generate a cryptographically random strong password (FR-1.5).
    Uses the 'secrets' module, NOT 'random' (secrets is cryptographically
    secure; random is not suitable for security purposes).

    Args:
        length (int): Desired password length, clamped to 12-32 (FR-1.5).
        use_upper (bool): Include uppercase letters.
        use_lower (bool): Include lowercase letters.
        use_digits (bool): Include digits.
        use_symbols (bool): Include symbols.

    Returns:
        str: A randomly generated password guaranteed to contain at
              least one character from each selected category.

    Example:
        >>> pwd = generate_password(16)
        >>> len(pwd)
        16
    """
    length = max(12, min(32, length))

    pools = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}?")

    if not pools:
        # Safety fallback: never generate from an empty pool
        pools = [string.ascii_lowercase]

    all_chars = "".join(pools)

    # Guarantee at least one character from each selected category
    password_chars = [secrets.choice(pool) for pool in pools]
    remaining = length - len(password_chars)
    password_chars += [secrets.choice(all_chars) for _ in range(remaining)]

    # Shuffle cryptographically (Fisher-Yates using secrets.randbelow)
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)


def _build_memorable_password(chunks, length, extras):
    """Build a memorable password from preselected chunks and extra characters."""
    password_chunks = []
    remaining_length = length - sum(len(extra) for extra in extras)

    for chunk in chunks:
        if not chunk:
            continue
        if len("".join(password_chunks) + chunk) <= remaining_length:
            password_chunks.append(chunk)
        elif not password_chunks:
            # If no chunk fits whole, truncate the first chunk to make room for extras.
            avail = max(0, remaining_length)
            password_chunks.append(chunk[:avail])
            break
        else:
            break

    if not password_chunks and not extras:
        # Fallback to a simple generated password if no memorable chunk is usable.
        return generate_password(length=length)

    combined = []
    for index, chunk in enumerate(password_chunks):
        combined.append(chunk)
        if index < len(extras):
            combined.append(extras[index])

    if len(extras) > len(password_chunks):
        combined.extend(extras[len(password_chunks):])

    password = "".join(combined)

    if len(password) > length:
        password = password[:length]

    if len(password) < length:
        filler_pool = []
        for extra in extras:
            filler_pool.extend(list(extra))
        for chunk in password_chunks:
            filler_pool.extend(list(chunk))
        if not filler_pool:
            filler_pool = list(string.ascii_lowercase)
        while len(password) < length:
            password += secrets.choice(filler_pool)

    return password


def generate_password_from_parts(
    length=16,
    word_count=0,
    words=None,
    digit_count=0,
    digits=None,
    symbol_count=0,
    symbols=None,
    char_groups=None,
):
    """Generate a password using user-provided parts.

    This generator preserves user hints so the password remains easier to
    memorise. Words and character groups are treated as meaningful chunks,
    and digits/symbols are inserted rather than shredding the hint text.

    Args:
        length (int): Desired password length, clamped to 12-32.
        word_count (int): How many word chunks to include (from `words`).
        words (list[str] | None): User-provided words.
        digit_count (int): Whether to include digits at least once.
        digits (list[str] | None): Digit characters pool (typically 0-9).
        symbol_count (int): Whether to include symbols at least once.
        symbols (list[str] | None): Symbol characters pool.
        char_groups (list[str] | None): User-provided character groups.

    Returns:
        str: Generated password.
    """
    length = max(12, min(32, int(length)))
    word_count = max(0, int(word_count or 0))

    selected_word_chunks = []
    if words and word_count > 0:
        safe_words = [w.strip() for w in words if w and w.strip()]
        if safe_words:
            word_count = min(word_count, len(safe_words), length)
            selected_word_chunks = safe_words[:word_count]

    group_chunks = []
    if char_groups:
        group_chunks = [g.strip() for g in char_groups if g and g.strip()]

    digit_chars = [c for c in (digits or []) if c]
    symbol_chars = [c for c in (symbols or []) if c]

    extras = []
    if symbol_chars and symbol_count > 0:
        extras.append(secrets.choice(symbol_chars))
    if digit_chars and digit_count > 0:
        extras.append(secrets.choice(digit_chars))

    if selected_word_chunks:
        return _build_memorable_password(selected_word_chunks, length, extras)

    if group_chunks:
        return _build_memorable_password(group_chunks, length, extras)

    if extras:
        password = "".join(extras)
        if len(password) < length:
            filler_pool = digit_chars + symbol_chars + list(string.ascii_lowercase)
            while len(password) < length:
                password += secrets.choice(filler_pool)
        return password[:length]

    return generate_password(length=length)

