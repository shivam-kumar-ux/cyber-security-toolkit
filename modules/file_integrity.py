"""
file_integrity.py
------------------
Module 2: File Integrity Monitor (FIM). Creates a SHA-256 hash baseline
of a folder, then watches for new, deleted, or modified files by
re-hashing on a configurable interval.

Syllabus Connection: Week 3 - CIA Triad (Integrity), Hashing
CIA Triad: Integrity
Requirements implemented: FR-2.1, FR-2.2, FR-2.3, FR-2.4, FR-2.5, FR-2.6,
                            NFR-4, NFR-8

Usage:
    from modules.file_integrity import create_baseline, scan_for_changes
    baseline = create_baseline("/path/to/folder")

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path

DEFAULT_BASELINE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "fim_baseline.json",
)

TOOL_VERSION = "1.0"


def _hash_file(filepath):
    """
    Compute the SHA-256 hash of a file's contents.

    Args:
        filepath (str): Path to the file to hash.

    Returns:
        str or None: Hex digest of the SHA-256 hash, or None if the
                       file could not be read (NFR-8: graceful errors).
    """
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (IOError, OSError, PermissionError):
        return None


def _scan_folder(folder_path, exclude_paths=None):
    """
    Walk a folder recursively and hash every file found.

    Args:
        folder_path (str): Path to the folder to scan.
        exclude_paths (set): Absolute file paths to skip (e.g. the
                               toolkit's own baseline/report files, so the
                               FIM doesn't flag itself when monitoring a
                               folder that contains the toolkit).

    Returns:
        dict: Mapping of absolute file path -> file metadata dict, or
              None if the folder does not exist.
    """
    if not os.path.isdir(folder_path):
        return None

    exclude_paths = exclude_paths or set()
    files = {}
    for root, _, filenames in os.walk(folder_path):
        for name in filenames:
            full_path = os.path.join(root, name)
            if full_path in exclude_paths:
                continue
            file_hash = _hash_file(full_path)
            if file_hash is None:
                continue
            try:
                stat = os.stat(full_path)
                files[full_path] = {
                    "sha256": file_hash,
                    "size_bytes": stat.st_size,
                    "last_modified": datetime.fromtimestamp(
                        stat.st_mtime
                    ).isoformat(timespec="seconds"),
                }
            except OSError:
                continue
    return files


def create_baseline(folder_path, baseline_path=DEFAULT_BASELINE_PATH):
    """
    Create a SHA-256 hash baseline of every file in a folder and save
    it as JSON (FR-2.1, FR-2.2).

    Args:
        folder_path (str): Path to the folder to baseline.
        baseline_path (str): Where to save the baseline JSON file.

    Returns:
        dict: {
            'success': bool,
            'error': str or None,
            'total_files': int,
            'baseline_path': str,
        }

    Example:
        >>> result = create_baseline("/nonexistent/folder")
        >>> result['success']
        False
    """
    folder_path = os.path.abspath(os.path.expanduser(folder_path))

    if not os.path.exists(folder_path):
        return {
            "success": False,
            "error": f"Folder not found: {folder_path}",
            "total_files": 0,
            "baseline_path": baseline_path,
        }

    if not os.path.isdir(folder_path):
        return {
            "success": False,
            "error": f"Path is not a folder: {folder_path}",
            "total_files": 0,
            "baseline_path": baseline_path,
        }

    files = _scan_folder(folder_path, exclude_paths={os.path.abspath(baseline_path)})

    if files is None:
        return {
            "success": False,
            "error": f"Could not read folder: {folder_path}",
            "total_files": 0,
            "baseline_path": baseline_path,
        }

    now = datetime.now().isoformat(timespec="seconds")
    for entry in files.values():
        entry["baseline_recorded"] = now

    baseline = {
        "metadata": {
            "created_at": now,
            "monitored_folder": folder_path,
            "total_files": len(files),
            "tool_version": TOOL_VERSION,
        },
        "files": files,
    }

    os.makedirs(os.path.dirname(baseline_path), exist_ok=True)
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2)

    return {
        "success": True,
        "error": None,
        "total_files": len(files),
        "baseline_path": baseline_path,
    }


def load_baseline(baseline_path=DEFAULT_BASELINE_PATH):
    """
    Load a previously saved baseline JSON file.

    Args:
        baseline_path (str): Path to the baseline JSON file.

    Returns:
        dict or None: The parsed baseline, or None if it does not exist
                        or is corrupted (NFR-8: graceful error handling).
    """
    if not os.path.exists(baseline_path):
        return None
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return None


def scan_for_changes(baseline_path=DEFAULT_BASELINE_PATH):
    """
    Re-scan the monitored folder and compare against the saved baseline
    to detect new, deleted, or modified files (FR-2.4).

    Args:
        baseline_path (str): Path to the baseline JSON file.

    Returns:
        dict: {
            'success': bool,
            'error': str or None,
            'new_files': list of str,
            'deleted_files': list of str,
            'modified_files': list of str,
            'unchanged_count': int,
            'scanned_at': str,
        }

    Example:
        >>> result = scan_for_changes("/nonexistent/baseline.json")
        >>> result['success']
        False
    """
    baseline = load_baseline(baseline_path)
    if baseline is None:
        return {
            "success": False,
            "error": "No baseline found. Please create a baseline first.",
            "new_files": [],
            "deleted_files": [],
            "modified_files": [],
            "unchanged_count": 0,
            "scanned_at": None,
        }

    folder_path = baseline["metadata"]["monitored_folder"]
    if not os.path.isdir(folder_path):
        return {
            "success": False,
            "error": f"Monitored folder no longer exists: {folder_path}",
            "new_files": [],
            "deleted_files": [],
            "modified_files": [],
            "unchanged_count": 0,
            "scanned_at": None,
        }

    current_files = _scan_folder(folder_path, exclude_paths={os.path.abspath(baseline_path)})
    baseline_files = baseline.get("files", {})

    new_files = sorted(set(current_files) - set(baseline_files))
    deleted_files = sorted(set(baseline_files) - set(current_files))

    modified_files = []
    unchanged_count = 0
    for path in set(current_files) & set(baseline_files):
        if current_files[path]["sha256"] != baseline_files[path]["sha256"]:
            modified_files.append(path)
        else:
            unchanged_count += 1
    modified_files.sort()

    return {
        "success": True,
        "error": None,
        "new_files": new_files,
        "deleted_files": deleted_files,
        "modified_files": modified_files,
        "unchanged_count": unchanged_count,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
    }


def update_baseline_entry(baseline_path, scan_result):
    """
    Update the baseline file after the user has reviewed and approved
    detected changes (FR-2.6) — simply re-creates the baseline from the
    current folder state.

    Args:
        baseline_path (str): Path to the baseline JSON file.
        scan_result (dict): Unused directly; included for API clarity.
                              The baseline is rebuilt from the live folder.

    Returns:
        dict: Result from create_baseline().
    """
    baseline = load_baseline(baseline_path)
    if baseline is None:
        return {
            "success": False,
            "error": "No baseline found to update.",
            "total_files": 0,
            "baseline_path": baseline_path,
        }
    folder_path = baseline["metadata"]["monitored_folder"]
    return create_baseline(folder_path, baseline_path)


def watch_loop(baseline_path, interval_seconds, max_cycles, alert_callback,
                stop_check=None):
    """
    Repeatedly scan for changes every N seconds (FR-2.3), invoking a
    callback whenever changes are detected.

    Args:
        baseline_path (str): Path to the baseline JSON file.
        interval_seconds (int): Seconds to wait between scans.
        max_cycles (int or None): Maximum number of scan cycles to run.
                                    None means run until interrupted.
        alert_callback (callable): Called with the scan_result dict after
                                     every cycle (even if no changes found).
        stop_check (callable): Optional no-arg function returning True
                                 when the loop should stop early.

    Returns:
        int: Number of scan cycles completed.
    """
    cycles = 0
    try:
        while max_cycles is None or cycles < max_cycles:
            result = scan_for_changes(baseline_path)
            alert_callback(result)
            cycles += 1
            if stop_check and stop_check():
                break
            if max_cycles is None or cycles < max_cycles:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        pass
    return cycles
