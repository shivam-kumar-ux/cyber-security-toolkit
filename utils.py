"""
utils.py
--------
Shared helper functions used across all modules: colourised terminal
output, report saving, timestamp generation, and safe input handling.

Syllabus Connection: Cross-cutting — used by Weeks 1-6
CIA Triad: N/A (infrastructure / shared utility code)

Usage:
    from utils import colorize, save_report, get_timestamp, banner

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import os
import sys
from datetime import datetime

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLOR_AVAILABLE = True
except ImportError:
    COLOR_AVAILABLE = False


# ---------------------------------------------------------------------------
# Colour helpers
# ---------------------------------------------------------------------------

_COLOR_MAP = {
    "green": Fore.GREEN if COLOR_AVAILABLE else "",
    "red": Fore.RED if COLOR_AVAILABLE else "",
    "yellow": Fore.YELLOW if COLOR_AVAILABLE else "",
    "cyan": Fore.CYAN if COLOR_AVAILABLE else "",
    "blue": Fore.BLUE if COLOR_AVAILABLE else "",
    "magenta": Fore.MAGENTA if COLOR_AVAILABLE else "",
    "white": Fore.WHITE if COLOR_AVAILABLE else "",
}
_RESET = Style.RESET_ALL if COLOR_AVAILABLE else ""
_BOLD = Style.BRIGHT if COLOR_AVAILABLE else ""


def colorize(text, color=None, bold=False):
    """
    Wrap text in ANSI colour codes if colorama is available.

    Args:
        text (str): The text to colourise.
        color (str): One of 'green', 'red', 'yellow', 'cyan', 'blue',
                      'magenta', 'white'. None for no colour.
        bold (bool): Whether to bold the text.

    Returns:
        str: Colourised text (or plain text if colorama unavailable).

    Example:
        >>> colorize("Safe", "green")
        '\\x1b[32mSafe\\x1b[0m'
    """
    if not COLOR_AVAILABLE or color is None:
        return text
    prefix = (_BOLD if bold else "") + _COLOR_MAP.get(color, "")
    return f"{prefix}{text}{_RESET}"


def print_color(text, color=None, bold=False):
    """
    Print colourised text directly to the terminal.

    Args:
        text (str): The text to print.
        color (str): Colour name (see colorize()).
        bold (bool): Whether to bold the text.
    """
    print(colorize(text, color, bold))


def banner(title, width=70, color="cyan"):
    """
    Print a clean section banner to the terminal.

    Args:
        title (str): Title text to display inside the banner.
        width (int): Total width of the banner in characters.
        color (str): Colour for the banner border and title.
    """
    border = "=" * width
    print_color(border, color, bold=True)
    print_color(title.center(width), color, bold=True)
    print_color(border, color, bold=True)


def risk_color(level):
    """
    Map a risk/verdict level string to an appropriate colour.

    Args:
        level (str): A verdict such as 'SAFE', 'WEAK', 'HIGH RISK', etc.

    Returns:
        str: A colour name suitable for colorize().

    Example:
        >>> risk_color("VERY WEAK")
        'red'
    """
    level = level.upper()
    if any(k in level for k in ("VERY WEAK", "PHISHING", "HIGH RISK", "DANGER")):
        return "red"
    if any(k in level for k in ("WEAK", "SUSPICIOUS", "WARNING")):
        return "yellow"
    if any(k in level for k in ("MODERATE", "LOW RISK")):
        return "yellow"
    if any(k in level for k in ("STRONG", "SAFE", "VERY STRONG")):
        return "green"
    return "white"


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

def get_timestamp(date_only=False):
    """
    Return the current timestamp as an ISO-formatted string.

    Args:
        date_only (bool): If True, return only YYYY-MM-DD.

    Returns:
        str: Timestamp string.

    Example:
        >>> get_timestamp(date_only=True)
        '2025-06-20'
    """
    now = datetime.now()
    if date_only:
        return now.strftime("%Y-%m-%d")
    return now.isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Report saving
# ---------------------------------------------------------------------------

def get_project_root():
    """
    Return the absolute path to the project root directory
    (the directory containing this utils.py file).

    Returns:
        str: Absolute path to the project root.
    """
    return os.path.dirname(os.path.abspath(__file__))


def ensure_reports_dir():
    """
    Ensure the reports/ directory exists, creating it if necessary.

    Returns:
        str: Absolute path to the reports directory.
    """
    reports_dir = os.path.join(get_project_root(), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    return reports_dir


def ensure_data_dir():
    """
    Ensure the data/ directory exists, creating it if necessary.

    Returns:
        str: Absolute path to the data directory.
    """
    data_dir = os.path.join(get_project_root(), "data")
    os.makedirs(data_dir, exist_ok=True)
    return data_dir


def save_report(filename, content):
    """
    Save text content to a file inside the reports/ directory.

    Args:
        filename (str): Name of the file (e.g. 'phishing_2025-06-20.txt').
        content (str): Full text content to write.

    Returns:
        str: Absolute path to the saved report file.

    Example:
        >>> save_report("test.txt", "hello")  # doctest: +SKIP
        '/path/to/reports/test.txt'
    """
    reports_dir = ensure_reports_dir()
    filepath = os.path.join(reports_dir, filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    return filepath


def append_log(filename, line):
    """
    Append a single line to a log file inside reports/, prefixed with
    a timestamp.

    Args:
        filename (str): Log file name (e.g. 'fim_alerts.log').
        line (str): The line of text to append (timestamp added automatically).

    Returns:
        str: Absolute path to the log file.
    """
    reports_dir = ensure_reports_dir()
    filepath = os.path.join(reports_dir, filename)
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(f"[{get_timestamp()}] {line}\n")
    return filepath


# ---------------------------------------------------------------------------
# Safe input helpers (NFR-8: validated input, no crash on bad input)
# ---------------------------------------------------------------------------

def safe_input(prompt, allow_empty=False):
    """
    Read a line of input, gracefully handling Ctrl+C / Ctrl+D.

    Args:
        prompt (str): Prompt text to display.
        allow_empty (bool): If False, re-prompts until non-empty input given.

    Returns:
        str or None: The user's input, or None if the user cancelled
        (Ctrl+C / Ctrl+D).
    """
    try:
        while True:
            value = input(prompt)
            if value.strip() or allow_empty:
                return value
            print_color("  Input cannot be empty. Please try again.", "yellow")
    except (KeyboardInterrupt, EOFError):
        print()
        print_color("Cancelled by user.", "yellow")
        return None


def safe_int_input(prompt, default=None, min_val=None, max_val=None):
    """
    Read an integer from the user, validating range and handling errors.

    Args:
        prompt (str): Prompt text to display.
        default (int): Value to return if the user presses Enter with no input.
        min_val (int): Minimum acceptable value (inclusive).
        max_val (int): Maximum acceptable value (inclusive).

    Returns:
        int or None: The validated integer, or None if cancelled.
    """
    while True:
        raw = safe_input(prompt, allow_empty=(default is not None))
        if raw is None:
            return None
        if raw.strip() == "" and default is not None:
            return default
        try:
            value = int(raw.strip())
        except ValueError:
            print_color("  Please enter a valid whole number.", "yellow")
            continue
        if min_val is not None and value < min_val:
            print_color(f"  Value must be at least {min_val}.", "yellow")
            continue
        if max_val is not None and value > max_val:
            print_color(f"  Value must be at most {max_val}.", "yellow")
            continue
        return value


def press_enter_to_continue():
    """Pause execution until the user presses Enter."""
    try:
        input(colorize("\nPress Enter to return to the menu...", "cyan"))
    except (KeyboardInterrupt, EOFError):
        print()


def wrap_text(text, width=78):
    """
    Wrap long text to a given terminal width for clean display.

    Args:
        text (str): Text to wrap.
        width (int): Maximum line width.

    Returns:
        str: Wrapped text with newlines inserted.
    """
    import textwrap
    return "\n".join(textwrap.fill(line, width) if line.strip() else line
                      for line in text.split("\n"))
