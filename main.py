#!/usr/bin/env python3
"""
main.py
-------
Personal Cyber Security Toolkit — Main Menu (entry point).

Displays a numbered main menu and routes the user to one of the 4
toolkit modules: Password Checker/Generator, File Integrity Monitor,
Phishing Email Analyser, and NIST Incident Response Report Generator.

Syllabus Connection: Cross-cutting — orchestrates Weeks 1, 3, 4, 6
CIA Triad: Confidentiality / Integrity / Availability (all three, via
            the 4 modules it routes to)
Requirements implemented: FR-5.1, FR-5.2, FR-5.3, FR-5.4, NFR-8

Usage:
    python3 main.py

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os
import sys
import platform

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils import (
    banner, print_color, colorize, safe_input, safe_int_input,
    press_enter_to_continue, risk_color, get_timestamp, save_report,
    append_log, ensure_reports_dir, ensure_data_dir, wrap_text,
)

try:
    import getpass
except ImportError:
    getpass = None

MODULE_DESCRIPTIONS = {
    "1": ("Password Checker + Generator",
          "Score a password's strength, see brute-force crack times,\n"
          "check it against a common-password list, and generate a\n"
          "strong random password."),
    "2": ("File Integrity Monitor",
          "Create a SHA-256 hash baseline of a folder, then watch it for\n"
          "new, deleted, or modified files over time."),
    "3": ("Phishing Email Analyser",
          "Paste raw email headers and get a 0-100 phishing risk score\n"
          "with a plain-English explanation of every red flag found."),
    "4": ("NIST Incident Response Report Generator",
          "Pick an attack scenario, answer guided questions for each\n"
          "NIST IR phase, and auto-generate a formatted incident report."),
}


def print_main_menu():
    """Display the numbered main menu with module descriptions (FR-5.1, FR-5.4)."""
    banner("PERSONAL CYBER SECURITY TOOLKIT", color="cyan")
    print()
    for key, (title, desc) in MODULE_DESCRIPTIONS.items():
        print_color(f"  [{key}] {title}", "white", bold=True)
        for line in desc.split("\n"):
            print_color(f"      {line}", "white")
        print()
    print_color("  [0] Exit", "yellow", bold=True)
    print()


def run_module_1():
    """Launch Module 1: Password Checker + Generator."""
    from modules.password_checker import score_password, generate_password
    from modules.brute_force_estimator import estimate_crack_times
    from modules.dictionary_attack import check_wordlist

    banner("MODULE 1: PASSWORD CHECKER + GENERATOR", color="blue")
    print_color("\n[1] Check a password's strength", "white")
    print_color("[2] Generate a strong random password", "white")
    print_color("[0] Back to main menu\n", "yellow")

    choice = safe_input("Select an option: ")
    if choice is None:
        return

    if choice.strip() == "1":
        if getpass:
            print_color("(Your input will be hidden as you type)", "cyan")
            try:
                password = getpass.getpass("Enter a password to analyse: ")
            except Exception:
                password = safe_input("Enter a password to analyse: ")
        else:
            password = safe_input("Enter a password to analyse: ")

        if not password:
            print_color("\nNo password entered.", "yellow")
            press_enter_to_continue()
            return

        result = score_password(password)
        crack_times = estimate_crack_times(password)
        dict_result = check_wordlist(password)

        print()
        banner("ANALYSIS RESULT", width=70, color="cyan")
        print_color(f"\nScore: {result['score']}/100", risk_color(result['verdict']), bold=True)
        print_color(f"Verdict: {result['verdict']}", risk_color(result['verdict']), bold=True)
        print_color(f"Length: {result['length']} characters", "white")

        print_color("\nCharacter variety:", "white", bold=True)
        for category, present in result["variety"].items():
            mark = "YES" if present else "NO"
            color = "green" if present else "red"
            print_color(f"  {category.capitalize()}: {mark}", color)

        print_color("\nEstimated brute-force crack time:", "white", bold=True)
        print_color(f"  Online attack (rate-limited):  {crack_times['online_attack']}", "white")
        print_color(f"  Fast GPU attack (MD5 hash):    {crack_times['fast_gpu_md5']}", "white")
        print_color(f"  Slow hash attack (bcrypt):     {crack_times['slow_hash_bcrypt']}", "white")

        print_color("\nDictionary check:", "white", bold=True)
        if not dict_result["wordlist_loaded"]:
            print_color("  Wordlist file not found - dictionary check skipped.", "yellow")
        elif dict_result["found"]:
            print_color(f"  WARNING: This password (or a close variant) is in the common", "red")
            print_color(f"  password wordlist of {dict_result['wordlist_size']} entries!", "red")
        else:
            print_color(f"  Not found in the common password wordlist "
                        f"({dict_result['wordlist_size']} entries checked).", "green")

        print_color("\nSuggestions:", "white", bold=True)
        for tip in result["feedback"]:
            print_color(f"  - {tip}", "cyan")

        print_color("\nNote: This password was never saved to disk (privacy by design).", "cyan")

    elif choice.strip() == "2":
        length = safe_int_input(
            "Password length (12-32, default 16): ", default=16, min_val=12, max_val=32
        )
        if length is None:
            return

        # Password generation wizard
        def _parse_csv_items(raw):
            parts = [p.strip() for p in raw.split(",")]
            return [p for p in parts if p]

        mode = safe_input(
            "Choose password building mode:\n"
            "  [1] Word-based (enter words, choose how many word chunks)\n"
            "  [2] Groups-based (enter character groups + optional symbols)\n"
            "Your choice (1-2): "
        )
        if mode is None:
            return
        mode = mode.strip()

        words = None
        word_count = 0
        digits = []
        symbols = []
        char_groups = None

        if mode == "1":
            raw_words = safe_input(
                "Enter the word list (comma-separated). Example: apple, rocket, blue: "
            )
            if raw_words is None:
                return
            words = _parse_csv_items(raw_words)
            if not words:
                print_color("\nNo words provided. Cancelled.", "yellow")
                press_enter_to_continue()
                return

            max_word_chunks = min(len(words), length)
            word_count = safe_int_input(
                f"How many word chunks should the password use? (1-{max_word_chunks}): ",
                default=min(2, max_word_chunks),
                min_val=1,
                max_val=max_word_chunks,
            )
            if word_count is None:
                return

            raw_extra = safe_input("Add digits and symbols too? [y/n] (default y): ", allow_empty=True)
            if raw_extra is None:
                return
            raw_extra = raw_extra.strip().lower() if raw_extra else "y"
            use_extra = raw_extra == "y"

            if use_extra:
                digits = list("0123456789")
                symbols = list("!@#$%^&*()-_=+[]{}?")

        elif mode == "2":
            raw_groups = safe_input(
                "Enter character groups (comma-separated). Example: ABC, xyz, hello: "
            )
            if raw_groups is None:
                return
            char_groups = _parse_csv_items(raw_groups)
            if not char_groups:
                print_color("\nNo character groups provided. Cancelled.", "yellow")
                press_enter_to_continue()
                return

            symbol_str = safe_input(
                "Enter symbols to use (type a set like !@#%$). Leave empty for none: ",
                allow_empty=True,
            )
            if symbol_str is None:
                return
            if symbol_str.strip():
                symbols = list(dict.fromkeys([c for c in symbol_str if c]))

            digit_mode = safe_input("Include digits? [y/n] (default y): ", allow_empty=True)
            if digit_mode is None:
                return
            digit_mode = digit_mode.strip().lower() if digit_mode else "y"
            if digit_mode == "y":
                digits = list("0123456789")

        else:
            print_color("\nInvalid mode. Cancelled.", "yellow")
            press_enter_to_continue()
            return

        from modules.password_checker import generate_password_from_parts
        new_password = generate_password_from_parts(
            length=length,
            word_count=word_count,
            words=words,
            digit_count=(1 if digits else 0),
            digits=digits,
            symbol_count=(1 if symbols else 0),
            symbols=symbols,
            char_groups=char_groups,
        )

        print()
        print_color("Generated password:", "white", bold=True)
        print_color(f"  {new_password}", "green", bold=True)
        print_color("\nThis password was generated using Python's 'secrets' module", "cyan")
        print_color("(cryptographically secure) and was not saved anywhere.", "cyan")

    press_enter_to_continue()


def run_module_2():
    """Launch Module 2: File Integrity Monitor."""
    from modules.file_integrity import (
        create_baseline, scan_for_changes, update_baseline_entry,
        watch_loop, DEFAULT_BASELINE_PATH,
    )

    banner("MODULE 2: FILE INTEGRITY MONITOR", color="blue")
    print_color("\n[1] Create a new baseline for a folder", "white")
    print_color("[2] Scan once for changes against existing baseline", "white")
    print_color("[3] Watch mode (repeated scanning)", "white")
    print_color("[4] Update baseline (approve current state as new baseline)", "white")
    print_color("[0] Back to main menu\n", "yellow")

    choice = safe_input("Select an option: ")
    if choice is None:
        return
    choice = choice.strip()

    if choice == "1":
        folder = safe_input("Enter the folder path to baseline: ")
        if folder is None:
            return
        result = create_baseline(folder)
        if result["success"]:
            print_color(f"\nBaseline created successfully!", "green", bold=True)
            print_color(f"Files hashed: {result['total_files']}", "green")
            print_color(f"Baseline saved to: {result['baseline_path']}", "cyan")
        else:
            print_color(f"\nError: {result['error']}", "red")

    elif choice == "2":
        result = scan_for_changes()
        _display_scan_result(result)

    elif choice == "3":
        interval = safe_int_input(
            "Scan interval in seconds (default 30): ", default=30, min_val=5, max_val=3600
        )
        if interval is None:
            return
        cycles = safe_int_input(
            "Number of scan cycles to run (default 5): ", default=5, min_val=1, max_val=1000
        )
        if cycles is None:
            return
        print_color(f"\nStarting watch mode: {cycles} cycles, every {interval}s.", "cyan")
        print_color("Press Ctrl+C to stop early.\n", "cyan")

        def alert_callback(result):
            print_color(f"\n--- Scan at {get_timestamp()} ---", "cyan")
            _display_scan_result(result, log_alerts=True)

        completed = watch_loop(DEFAULT_BASELINE_PATH, interval, cycles, alert_callback)
        print_color(f"\nWatch mode complete. {completed} scan cycle(s) run.", "green")

    elif choice == "4":
        confirm = safe_input("This will overwrite the baseline with the current folder state. Continue? (y/n): ")
        if confirm and confirm.strip().lower() == "y":
            result = update_baseline_entry(DEFAULT_BASELINE_PATH, None)
            if result["success"]:
                print_color(f"\nBaseline updated. {result['total_files']} files recorded.", "green")
            else:
                print_color(f"\nError: {result['error']}", "red")
        else:
            print_color("Cancelled.", "yellow")

    press_enter_to_continue()


def _display_scan_result(result, log_alerts=False):
    """Helper: print a FIM scan result and optionally log alerts to disk."""
    if not result["success"]:
        print_color(f"\nError: {result['error']}", "red")
        return

    total_changes = (len(result["new_files"]) + len(result["deleted_files"])
                      + len(result["modified_files"]))

    if total_changes == 0:
        print_color(f"\nNo changes detected. {result['unchanged_count']} file(s) unchanged.", "green")
        return

    print_color(f"\n{total_changes} change(s) detected!", "red", bold=True)

    for f in result["new_files"]:
        msg = f"NEW FILE DETECTED: {f}"
        print_color(f"  [+] {msg}", "yellow")
        if log_alerts:
            append_log("fim_alerts.log", msg)

    for f in result["deleted_files"]:
        msg = f"FILE DELETED: {f}"
        print_color(f"  [-] {msg}", "red")
        if log_alerts:
            append_log("fim_alerts.log", msg)

    for f in result["modified_files"]:
        msg = f"FILE MODIFIED: {f}"
        print_color(f"  [~] {msg}", "red")
        if log_alerts:
            append_log("fim_alerts.log", msg)


def run_module_3():
    """Launch Module 3: Phishing Email Header Analyser."""
    from modules.phishing_analyser import analyse_headers, format_report

    banner("MODULE 3: PHISHING EMAIL HEADER ANALYSER", color="blue")
    print_color("\nPaste the raw email header text below.", "white")
    print_color("Type 'END' on its own line when finished.\n", "cyan")

    lines = []
    try:
        while True:
            line = input()
            if line.strip().upper() == "END":
                break
            lines.append(line)
    except (KeyboardInterrupt, EOFError):
        print()
        print_color("Cancelled.", "yellow")
        press_enter_to_continue()
        return

    raw_text = "\n".join(lines)
    result = analyse_headers(raw_text)

    if result["error"]:
        print_color(f"\nError: {result['error']}", "red")
        press_enter_to_continue()
        return

    print()
    banner("PHISHING ANALYSIS RESULT", width=70, color="cyan")
    color = risk_color(result["risk_level"])
    print_color(f"\nRisk Score: {result['score']}/100", color, bold=True)
    print_color(f"Risk Level: {result['risk_level']}", color, bold=True)

    print_color(f"\nRed flags detected ({len(result['flags_triggered'])} of {result['flags_checked']} checks):", "white", bold=True)
    if result["flags_triggered"]:
        for flag in result["flags_triggered"]:
            print_color(f"\n  [+{flag['points']} pts] {flag['flag']}", "yellow", bold=True)
            print_color(f"  {wrap_text(flag['message'], 66)}", "white")
    else:
        print_color("  None detected.", "green")

    print_color("\nNote: Even a SAFE score does not guarantee legitimacy.", "cyan")
    print_color("Always verify unexpected requests through a known channel.", "cyan")

    filename = f"phishing_{get_timestamp(date_only=True)}.txt"
    report_text = format_report(raw_text, result)
    path = save_report(filename, report_text)
    print_color(f"\nReport saved to: {path}", "green")

    press_enter_to_continue()


def run_module_4():
    """Launch Module 4: NIST Incident Response Report Generator."""
    from modules.nist_ir_generator import (
        load_scenarios, get_scenario_menu, get_questions_for_phase,
        build_report, build_filename, NIST_PHASES, PHASE_TITLES,
    )

    banner("MODULE 4: NIST INCIDENT RESPONSE REPORT GENERATOR", color="blue")

    scenarios = load_scenarios()
    if not scenarios:
        print_color("\nError: Could not load scenario data (data/scenarios.json).", "red")
        press_enter_to_continue()
        return

    menu = get_scenario_menu(scenarios)
    print_color("\nSelect an attack scenario:\n", "white")
    for i, (key, name) in enumerate(menu, start=1):
        print_color(f"  [{i}] {name}", "white")
    print_color("  [0] Back to main menu\n", "yellow")

    choice = safe_int_input("Select a scenario: ", min_val=0, max_val=len(menu))
    if choice is None or choice == 0:
        return

    scenario_key, scenario_name = menu[choice - 1]
    scenario_data = scenarios[scenario_key]

    print_color(f"\nSelected: {scenario_name}", "cyan", bold=True)
    print_color(f"{scenario_data['description']}\n", "white")

    answers = {}
    try:
        for phase in NIST_PHASES:
            print_color(f"\n--- {PHASE_TITLES[phase]} ---", "blue", bold=True)
            questions = get_questions_for_phase(phase)
            phase_answers = {}
            for q in questions:
                print_color(f"\n{q['text']}", "white")
                for i, opt in enumerate(q["options"], start=1):
                    print_color(f"  [{i}] {opt}", "white")
                ans_idx = safe_int_input("  Your choice: ", min_val=1, max_val=len(q["options"]))
                if ans_idx is None:
                    raise KeyboardInterrupt
                phase_answers[q["id"]] = q["options"][ans_idx - 1]
            answers[phase] = phase_answers
    except KeyboardInterrupt:
        print()
        print_color("Report generation cancelled.", "yellow")
        press_enter_to_continue()
        return

    report_text = build_report(scenario_key, scenario_data, answers)
    filename = build_filename(scenario_data)
    path = save_report(filename, report_text)

    print()
    banner("REPORT GENERATED", width=70, color="green")
    print_color(f"\nIncident report saved to: {path}", "green", bold=True)
    print_color("\nPreview:\n", "cyan")
    preview_lines = report_text.split("\n")[:15]
    for line in preview_lines:
        print_color(line, "white")
    print_color("  ... (see full report file for complete details) ...", "cyan")

    press_enter_to_continue()


def main():
    """Main entry point: display menu, route to modules (FR-5.1 to FR-5.4)."""
    ensure_reports_dir()
    ensure_data_dir()

    routes = {
        "1": run_module_1,
        "2": run_module_2,
        "3": run_module_3,
        "4": run_module_4,
    }

    while True:
        os.system("cls" if platform.system() == "Windows" else "clear")
        print_main_menu()
        choice = safe_input("Select a module (0-4): ")

        if choice is None:
            break

        choice = choice.strip()
        if choice == "0":
            print_color("\nGoodbye! Stay safe out there.", "cyan", bold=True)
            break
        elif choice in routes:
            try:
                routes[choice]()
            except Exception as exc:
                print_color(f"\nAn unexpected error occurred: {exc}", "red")
                print_color("Returning to main menu.", "yellow")
                press_enter_to_continue()
        else:
            print_color("\nInvalid choice. Please select 0-4.", "yellow")
            press_enter_to_continue()


if __name__ == "__main__":
    main()
