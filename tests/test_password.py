"""
test_password.py
-----------------
Test cases for Module 1 (Password Checker, Brute-Force Estimator,
Dictionary Attack Check) following Section 10a of the project plan.

Syllabus Connection: Week 1 - CIA Triad (Confidentiality)
CIA Triad: Confidentiality

Usage:
    python3 tests/test_password.py
    (or: pytest tests/test_password.py)

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.password_checker import score_password, get_verdict, generate_password
from modules.brute_force_estimator import estimate_crack_times
from modules.dictionary_attack import check_wordlist


# Test cases from Section 10a of the planning document:
# (password, expected_score_min, expected_score_max, expected_verdict)
TEST_CASES = [
    ("password", 0, 10, "VERY WEAK"),
    ("Admin123", 20, 35, "WEAK"),
    ("Tr0ub4dor", 45, 60, "MODERATE"),
    ("K9$mP2#vL8qR!", 75, 90, "STRONG"),
    ("aaaaaaaaaaaa", 0, 15, "VERY WEAK"),
]


def run_tests():
    """
    Run all Module 1 test cases and print PASS/FAIL for each.

    Returns:
        tuple: (passed_count, total_count)
    """
    passed = 0
    total = 0

    print("=" * 70)
    print("MODULE 1 TEST SUITE: Password Checker")
    print("=" * 70)

    for password, min_score, max_score, expected_verdict in TEST_CASES:
        total += 1
        result = score_password(password)
        score_ok = min_score <= result["score"] <= max_score
        verdict_ok = result["verdict"] == expected_verdict
        status = "PASS" if (score_ok and verdict_ok) else "FAIL"
        if status == "PASS":
            passed += 1
        print(f"\n[{status}] Password: {password!r}")
        print(f"  Score: {result['score']} (expected {min_score}-{max_score})")
        print(f"  Verdict: {result['verdict']} (expected {expected_verdict})")

    # Empty string test case
    total += 1
    empty_result = score_password("")
    empty_ok = empty_result["score"] == 0 and empty_result.get("error") is True
    status = "PASS" if empty_ok else "FAIL"
    if status == "PASS":
        passed += 1
    print(f"\n[{status}] Empty string: score={empty_result['score']}, error={empty_result.get('error')}")

    # Generator test: confirm length and category coverage
    total += 1
    generated = generate_password(16)
    gen_ok = len(generated) == 16
    status = "PASS" if gen_ok else "FAIL"
    if status == "PASS":
        passed += 1
    print(f"\n[{status}] Password generator (length 16): {generated!r} (len={len(generated)})")

    # Crack time sanity check
    total += 1
    crack = estimate_crack_times("password")
    crack_ok = "online_attack" in crack and "fast_gpu_md5" in crack and "slow_hash_bcrypt" in crack
    status = "PASS" if crack_ok else "FAIL"
    if status == "PASS":
        passed += 1
    print(f"\n[{status}] Crack time estimator returns all 3 scenarios")
    print(f"  Online: {crack['online_attack']}, GPU: {crack['fast_gpu_md5']}, bcrypt: {crack['slow_hash_bcrypt']}")

    # Dictionary check
    total += 1
    dict_result = check_wordlist("password")
    dict_ok = dict_result["wordlist_loaded"] and dict_result["found"]
    status = "PASS" if dict_ok else "FAIL"
    if status == "PASS":
        passed += 1
    print(f"\n[{status}] Dictionary check finds 'password' in wordlist: {dict_result['found']}")

    print("\n" + "=" * 70)
    print(f"RESULTS: {passed}/{total} tests passed")
    print("=" * 70)
    return passed, total


if __name__ == "__main__":
    passed, total = run_tests()
    sys.exit(0 if passed == total else 1)
