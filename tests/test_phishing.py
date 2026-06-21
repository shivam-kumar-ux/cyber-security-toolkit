"""
test_phishing.py
-----------------
Test cases for Module 3 (Phishing Email Header Analyser) following
Section 10c of the project plan.

Syllabus Connection: Week 4 - Social Engineering, Email Security
CIA Triad: Confidentiality

Usage:
    python3 tests/test_phishing.py
    (or: pytest tests/test_phishing.py)

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.phishing_analyser import analyse_headers

SAMPLE_HEADER_PATH = os.path.join(os.path.dirname(__file__), "sample_email_header.txt")

FAKE_SUSPICIOUS_HEADER = """From: SBI Bank <accounts@sbi.com>
Reply-To: attacker@evil.ru
Return-Path: <bounce@evil.ru>
Subject: URGENT: Verify your account NOW
Date: Thu, 20 Jun 2025 03:00:00 +0000
X-Mailer: Mass Mailer Pro
Received: from unknown (unknown [1.2.3.4]) by mx1.evil.ru
Received: from relay2.evil.ru (relay2.evil.ru [5.6.7.8]) by mx2.evil.ru
Received: from relay3.evil.ru (relay3.evil.ru [9.10.11.12]) by mx3.evil.ru
Received: from relay4.evil.ru (relay4.evil.ru [13.14.15.16]) by mx4.evil.ru
Received: from relay5.evil.ru (relay5.evil.ru [17.18.19.20]) by mx5.evil.ru
Received-SPF: fail (sbi.com: domain of accounts@sbi.com does not designate 1.2.3.4 as permitted sender)
"""

SPF_FAIL_HEADER = """From: Test Sender <test@example.com>
Subject: Normal subject line
Date: Thu, 20 Jun 2025 10:00:00 +0000
Received-SPF: fail (example.com: domain does not designate sender as permitted)
"""

URGENCY_HEADER = """From: Service <service@example.com>
Subject: URGENT: Verify your account NOW
Date: Thu, 20 Jun 2025 10:00:00 +0000
"""


def run_tests():
    """
    Run all Module 3 test cases and print PASS/FAIL for each.

    Returns:
        tuple: (passed_count, total_count)
    """
    passed = 0
    total = 0

    print("=" * 70)
    print("MODULE 3 TEST SUITE: Phishing Email Header Analyser")
    print("=" * 70)

    # Test 1: Legitimate email from Gmail -> score < 30 (SAFE)
    total += 1
    if os.path.exists(SAMPLE_HEADER_PATH):
        with open(SAMPLE_HEADER_PATH, "r") as f:
            legit_text = f.read()
        result = analyse_headers(legit_text)
        ok = result["score"] < 30
        print(f"\n[{'PASS' if ok else 'FAIL'}] Legitimate Gmail email scores < 30 "
              f"(got {result['score']}, level={result['risk_level']})")
        passed += ok
    else:
        print("\n[SKIP] sample_email_header.txt not found")

    # Test 2: Fake header with From/Reply-To mismatch -> score > 60
    total += 1
    result = analyse_headers(FAKE_SUSPICIOUS_HEADER)
    ok = result["score"] > 60
    print(f"\n[{'PASS' if ok else 'FAIL'}] Suspicious spoofed email scores > 60 "
          f"(got {result['score']}, level={result['risk_level']})")
    passed += ok

    # Test 3: SPF fail detected and adds correct points (15)
    total += 1
    result = analyse_headers(SPF_FAIL_HEADER)
    spf_flags = [f for f in result["flags_triggered"] if "SPF" in f["flag"]]
    ok = len(spf_flags) == 1 and spf_flags[0]["points"] == 15
    print(f"\n[{'PASS' if ok else 'FAIL'}] SPF failure flag detected with 15 points "
          f"(flags found: {[f['flag'] for f in spf_flags]})")
    passed += ok

    # Test 4: Urgency keyword in subject triggers flag
    total += 1
    result = analyse_headers(URGENCY_HEADER)
    urgency_flags = [f for f in result["flags_triggered"] if "Urgency" in f["flag"]]
    ok = len(urgency_flags) == 1
    print(f"\n[{'PASS' if ok else 'FAIL'}] Urgency keyword flag triggered "
          f"(found: {len(urgency_flags)})")
    passed += ok

    # Test 5: Empty input -> graceful error
    total += 1
    result = analyse_headers("")
    ok = result["error"] is not None and "no header data" in result["error"].lower()
    print(f"\n[{'PASS' if ok else 'FAIL'}] Empty input gives graceful error "
          f"('{result['error']}')")
    passed += ok

    print("\n" + "=" * 70)
    print(f"RESULTS: {passed}/{total} tests passed")
    print("=" * 70)
    return passed, total


if __name__ == "__main__":
    passed, total = run_tests()
    sys.exit(0 if passed == total else 1)
