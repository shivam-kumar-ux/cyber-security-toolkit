"""
test_fim.py
-----------
Test cases for Module 2 (File Integrity Monitor) following Section 10b
of the project plan.

Syllabus Connection: Week 3 - CIA Triad (Integrity)
CIA Triad: Integrity

Usage:
    python3 tests/test_fim.py
    (or: pytest tests/test_fim.py)

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os
import sys
import shutil
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.file_integrity import create_baseline, scan_for_changes


def run_tests():
    """
    Run all Module 2 test cases against a temporary folder and print
    PASS/FAIL for each.

    Returns:
        tuple: (passed_count, total_count)
    """
    passed = 0
    total = 0

    print("=" * 70)
    print("MODULE 2 TEST SUITE: File Integrity Monitor")
    print("=" * 70)

    test_dir = tempfile.mkdtemp(prefix="fim_test_")
    baseline_dir = tempfile.mkdtemp(prefix="fim_baseline_")
    baseline_path = os.path.join(baseline_dir, "_test_baseline.json")

    try:
        # Test 1: Create 3 files, baseline, confirm 3 entries
        total += 1
        for i in range(3):
            with open(os.path.join(test_dir, f"file{i}.txt"), "w") as f:
                f.write(f"content {i}")
        result = create_baseline(test_dir, baseline_path)
        ok = result["success"] and result["total_files"] == 3
        print(f"\n[{'PASS' if ok else 'FAIL'}] Baseline created with 3 files "
              f"(got {result['total_files']})")
        passed += ok

        # Test 2: Add a new file -> NEW FILE DETECTED
        total += 1
        time.sleep(0.05)
        with open(os.path.join(test_dir, "file_new.txt"), "w") as f:
            f.write("new content")
        scan = scan_for_changes(baseline_path)
        ok = scan["success"] and len(scan["new_files"]) == 1
        print(f"\n[{'PASS' if ok else 'FAIL'}] New file detected "
              f"(found {len(scan['new_files'])} new file(s))")
        passed += ok

        # Re-baseline before next test to isolate it
        create_baseline(test_dir, baseline_path)

        # Test 3: Delete a file -> FILE DELETED
        total += 1
        os.remove(os.path.join(test_dir, "file0.txt"))
        scan = scan_for_changes(baseline_path)
        ok = scan["success"] and len(scan["deleted_files"]) == 1
        print(f"\n[{'PASS' if ok else 'FAIL'}] File deletion detected "
              f"(found {len(scan['deleted_files'])} deleted file(s))")
        passed += ok

        # Re-baseline before next test
        create_baseline(test_dir, baseline_path)

        # Test 4: Modify a file -> FILE MODIFIED, shows filename
        total += 1
        time.sleep(0.05)
        modified_path = os.path.join(test_dir, "file1.txt")
        with open(modified_path, "w") as f:
            f.write("MODIFIED CONTENT")
        scan = scan_for_changes(baseline_path)
        ok = (scan["success"] and len(scan["modified_files"]) == 1
              and modified_path in scan["modified_files"])
        print(f"\n[{'PASS' if ok else 'FAIL'}] File modification detected and named "
              f"(modified: {scan['modified_files']})")
        passed += ok

        # Test 5: Empty folder -> graceful handling
        total += 1
        empty_dir = tempfile.mkdtemp(prefix="fim_empty_")
        empty_baseline = os.path.join(baseline_dir, "_empty_baseline.json")
        result = create_baseline(empty_dir, empty_baseline)
        ok = result["success"] and result["total_files"] == 0
        print(f"\n[{'PASS' if ok else 'FAIL'}] Empty folder handled gracefully "
              f"(success={result['success']}, files={result['total_files']})")
        passed += ok
        shutil.rmtree(empty_dir, ignore_errors=True)

        # Test 6: Nonexistent folder -> helpful error message
        total += 1
        result = create_baseline("/this/path/does/not/exist/at/all")
        ok = (not result["success"]) and "not found" in result["error"].lower()
        print(f"\n[{'PASS' if ok else 'FAIL'}] Nonexistent folder gives helpful error "
              f"('{result['error']}')")
        passed += ok

    finally:
        shutil.rmtree(test_dir, ignore_errors=True)
        shutil.rmtree(baseline_dir, ignore_errors=True)

    print("\n" + "=" * 70)
    print(f"RESULTS: {passed}/{total} tests passed")
    print("=" * 70)
    return passed, total


if __name__ == "__main__":
    passed, total = run_tests()
    sys.exit(0 if passed == total else 1)
