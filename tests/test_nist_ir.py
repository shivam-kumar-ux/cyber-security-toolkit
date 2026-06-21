"""
test_nist_ir.py
----------------
Test cases for Module 4 (NIST Incident Response Report Generator)
following Section 10d of the project plan.

Syllabus Connection: Week 6 - Incident Response, NIST Framework
CIA Triad: Confidentiality / Integrity / Availability

Usage:
    python3 tests/test_nist_ir.py
    (or: pytest tests/test_nist_ir.py)

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.nist_ir_generator import (
    load_scenarios, get_scenario_menu, get_questions_for_phase,
    build_report, build_filename, NIST_PHASES, PHASE_TITLES,
)


def _build_dummy_answers():
    """Build a complete dummy answer set covering all 4 phases."""
    answers = {}
    for phase in NIST_PHASES:
        questions = get_questions_for_phase(phase)
        answers[phase] = {q["id"]: q["options"][0] for q in questions}
    return answers


def run_tests():
    """
    Run all Module 4 test cases and print PASS/FAIL for each.

    Returns:
        tuple: (passed_count, total_count)
    """
    passed = 0
    total = 0

    print("=" * 70)
    print("MODULE 4 TEST SUITE: NIST Incident Response Report Generator")
    print("=" * 70)

    scenarios = load_scenarios()

    # Test 1: DDoS scenario report is generated successfully
    total += 1
    ok = "ddos" in scenarios
    print(f"\n[{'PASS' if ok else 'FAIL'}] DDoS scenario present in scenarios.json")
    passed += ok

    if ok:
        ddos_data = scenarios["ddos"]
        answers = _build_dummy_answers()
        report = build_report("ddos", ddos_data, answers)

        # Test 2: All 4 NIST IR phases present in the report
        total += 1
        phase_titles_present = all(PHASE_TITLES[p] in report for p in NIST_PHASES)
        print(f"\n[{'PASS' if phase_titles_present else 'FAIL'}] All 4 NIST IR phases present in report")
        passed += phase_titles_present

        # Test 3: NIST CSF 5 functions section present
        total += 1
        csf_functions = ["IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"]
        csf_present = all(func in report for func in csf_functions)
        print(f"\n[{'PASS' if csf_present else 'FAIL'}] NIST CSF 5 functions (Identify-Recover) present")
        passed += csf_present

        # Filename check
        total += 1
        filename = build_filename(ddos_data)
        ok_filename = filename.startswith("incident_") and filename.endswith(".txt")
        print(f"\n[{'PASS' if ok_filename else 'FAIL'}] Report filename follows convention "
              f"('{filename}')")
        passed += ok_filename

    # Test 4: Ransomware scenario IoC checklist differs from DDoS
    total += 1
    if "ransomware" in scenarios and "ddos" in scenarios:
        ddos_iocs = set(scenarios["ddos"]["typical_iocs"])
        ransomware_iocs = set(scenarios["ransomware"]["typical_iocs"])
        ok = ddos_iocs != ransomware_iocs
        print(f"\n[{'PASS' if ok else 'FAIL'}] Ransomware IoC checklist differs from DDoS")
        passed += ok
    else:
        print("\n[FAIL] Missing ransomware or ddos scenario data")

    # Test 5: Verify 5 scenarios exist (FR-4.1)
    total += 1
    menu = get_scenario_menu(scenarios)
    ok = len(menu) == 5
    print(f"\n[{'PASS' if ok else 'FAIL'}] Exactly 5 attack scenarios available "
          f"(found {len(menu)}: {[name for _, name in menu]})")
    passed += ok

    print("\n" + "=" * 70)
    print(f"RESULTS: {passed}/{total} tests passed")
    print("=" * 70)
    print("\nNote: Ctrl+C graceful-exit behaviour (test case 5 in Section 10d)")
    print("is implemented in main.py's run_module_4() via a try/except")
    print("KeyboardInterrupt block, and is best verified interactively by")
    print("running 'python3 main.py' and pressing Ctrl+C during the question flow.")
    return passed, total


if __name__ == "__main__":
    passed, total = run_tests()
    sys.exit(0 if passed == total else 1)
