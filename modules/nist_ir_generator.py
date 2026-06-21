"""
nist_ir_generator.py
---------------------
Module 4: NIST Incident Response Report Generator. Walks the user
through all 4 NIST IR phases (Preparation, Detection & Analysis,
Containment/Eradication/Recovery, Post-Incident) for a chosen attack
scenario, then auto-generates a formatted incident report.

Syllabus Connection: Week 6 - Incident Response, NIST Framework
CIA Triad: Confidentiality / Integrity / Availability (depends on scenario)
Requirements implemented: FR-4.1 through FR-4.6

Usage:
    from modules.nist_ir_generator import load_scenarios, build_report
    scenarios = load_scenarios()
    report_text = build_report(scenario_key, answers)

Author: Cyber Security Toolkit Project
Date: June 2025
"""

import json
import os
import re
from datetime import datetime

DEFAULT_SCENARIOS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "scenarios.json",
)

# 4 NIST IR phases in order (FR-4.2)
NIST_PHASES = [
    "preparation",
    "detection_analysis",
    "containment_eradication_recovery",
    "post_incident",
]

PHASE_TITLES = {
    "preparation": "Phase 1: Preparation",
    "detection_analysis": "Phase 2: Detection & Analysis",
    "containment_eradication_recovery": "Phase 3: Containment, Eradication & Recovery",
    "post_incident": "Phase 4: Post-Incident Activity",
}

# Guided questions per phase, 3-5 each, with multiple-choice or yes/no
# answers (FR-4.3). Generic across scenarios; scenario-specific context
# is injected via the scenario name/description in the report header.
PHASE_QUESTIONS = {
    "preparation": [
        {
            "id": "prep_plan_exists",
            "text": "Did you have a written incident response plan before this happened?",
            "options": ["Yes", "No", "Partially / informal plan only"],
        },
        {
            "id": "prep_backups",
            "text": "Were recent backups of critical systems/data available?",
            "options": ["Yes, tested backups", "Yes, but untested", "No"],
        },
        {
            "id": "prep_contacts",
            "text": "Did you have an up-to-date contact list (IT, management, legal/CERT-In)?",
            "options": ["Yes", "No"],
        },
        {
            "id": "prep_tools",
            "text": "Were monitoring/security tools (firewall, antivirus, logging) already in place?",
            "options": ["Yes, comprehensive", "Yes, minimal", "No"],
        },
    ],
    "detection_analysis": [
        {
            "id": "det_how_found",
            "text": "How was the incident first detected?",
            "options": ["Automated alert/monitoring tool", "User report",
                        "Manual review/audit", "Third party notified us"],
        },
        {
            "id": "det_time_to_detect",
            "text": "Approximately how long after the incident started was it detected?",
            "options": ["Within minutes", "Within hours", "Within days", "Longer than a week"],
        },
        {
            "id": "det_severity",
            "text": "How would you rate the severity/impact of this incident?",
            "options": ["Low", "Medium", "High", "Critical"],
        },
        {
            "id": "det_scope_known",
            "text": "Is the full scope of affected systems/data currently known?",
            "options": ["Yes, fully scoped", "Partially scoped", "Not yet known"],
        },
    ],
    "containment_eradication_recovery": [
        {
            "id": "cont_isolated",
            "text": "Were affected systems isolated/disconnected from the network?",
            "options": ["Yes, immediately", "Yes, after some delay", "No"],
        },
        {
            "id": "cont_root_cause",
            "text": "Has the root cause (vulnerability, malware, compromised account) been identified?",
            "options": ["Yes, fully identified", "Partially identified", "Not yet identified"],
        },
        {
            "id": "cont_eradicated",
            "text": "Has the threat (malware, unauthorised access, etc.) been removed?",
            "options": ["Yes, confirmed removed", "In progress", "Not yet started"],
        },
        {
            "id": "cont_recovery",
            "text": "What is the current recovery status of affected systems?",
            "options": ["Fully restored", "Partially restored", "Not yet started"],
        },
    ],
    "post_incident": [
        {
            "id": "post_report_written",
            "text": "Will a formal post-incident report be documented and shared with stakeholders?",
            "options": ["Yes", "No", "Not decided yet"],
        },
        {
            "id": "post_lessons",
            "text": "Were any process or technical gaps identified during this incident?",
            "options": ["Yes, several", "Yes, a few minor ones", "No gaps identified"],
        },
        {
            "id": "post_plan_update",
            "text": "Will the incident response plan be updated based on lessons learned?",
            "options": ["Yes", "No", "Not applicable"],
        },
    ],
}


def load_scenarios(path=DEFAULT_SCENARIOS_PATH):
    """
    Load the NIST IR scenario templates from JSON (FR-4.1).

    Args:
        path (str): Path to scenarios.json.

    Returns:
        dict: Scenario key -> scenario template dict. Empty dict if the
              file is missing or corrupted (NFR-8: graceful handling).
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return {}


def get_scenario_menu(scenarios):
    """
    Build an ordered list of (key, display_name) tuples for the scenario
    selection menu (FR-4.1: 5 attack scenarios).

    Args:
        scenarios (dict): Output from load_scenarios().

    Returns:
        list of tuple: [(key, name), ...]
    """
    return [(key, data["name"]) for key, data in scenarios.items()]


def get_questions_for_phase(phase):
    """
    Return the guided question list for a given NIST IR phase.

    Args:
        phase (str): One of the keys in NIST_PHASES.

    Returns:
        list of dict: Question definitions for that phase.
    """
    return PHASE_QUESTIONS.get(phase, [])


def _safe_filename_part(text):
    """
    Sanitise a string for safe use inside a filename.

    Args:
        text (str): Raw text (e.g. scenario name).

    Returns:
        str: Filesystem-safe string (alphanumerics, underscores, hyphens).
    """
    cleaned = re.sub(r"[^\w\s-]", "", text).strip()
    return re.sub(r"[\s]+", "_", cleaned)


def build_report(scenario_key, scenario_data, answers, incident_date=None):
    """
    Build a complete formatted NIST IR report from collected answers
    (FR-4.4, FR-4.5).

    Args:
        scenario_key (str): The scenario identifier (e.g. 'ddos').
        scenario_data (dict): The scenario template from scenarios.json.
        answers (dict): Mapping of phase -> {question_id: selected_answer}.
        incident_date (str): ISO date of the incident; defaults to now.

    Returns:
        str: Fully formatted incident response report text.

    Example:
        >>> data = {"name": "Test", "description": "desc",
        ...         "cia_violated": ["Availability"], "typical_iocs": [],
        ...         "nist_csf_actions": {"identify": "x", "protect": "y",
        ...                              "detect": "z", "respond": "a", "recover": "b"}}
        >>> text = build_report("test", data, {})
        >>> "INCIDENT RESPONSE REPORT" in text
        True
    """
    if incident_date is None:
        incident_date = datetime.now().strftime("%Y-%m-%d")
    generated_at = datetime.now().isoformat(timespec="seconds")

    lines = []
    lines.append("=" * 72)
    lines.append("NIST INCIDENT RESPONSE REPORT")
    lines.append("=" * 72)
    lines.append(f"Incident Type: {scenario_data['name']}")
    lines.append(f"Incident Date: {incident_date}")
    lines.append(f"Report Generated: {generated_at}")
    lines.append("")

    # Incident summary (FR-4.5)
    lines.append("-" * 72)
    lines.append("1. INCIDENT SUMMARY")
    lines.append("-" * 72)
    lines.append(scenario_data.get("description", ""))
    cia = ", ".join(scenario_data.get("cia_violated", []))
    lines.append(f"CIA Triad Principle(s) Violated: {cia}")
    lines.append("")

    # Timeline (FR-4.5) — built from detection-phase answers if available
    lines.append("-" * 72)
    lines.append("2. TIMELINE")
    lines.append("-" * 72)
    det_answers = answers.get("detection_analysis", {})
    lines.append(f"Incident Date: {incident_date}")
    if det_answers.get("det_time_to_detect"):
        lines.append(f"Time to Detection: {det_answers['det_time_to_detect']}")
    if det_answers.get("det_how_found"):
        lines.append(f"Detection Method: {det_answers['det_how_found']}")
    if det_answers.get("det_severity"):
        lines.append(f"Severity Rating: {det_answers['det_severity']}")
    lines.append("")

    # Affected systems (FR-4.5)
    lines.append("-" * 72)
    lines.append("3. AFFECTED SYSTEMS")
    lines.append("-" * 72)
    scope = det_answers.get("det_scope_known", "Not recorded")
    lines.append(f"Scope known at time of report: {scope}")
    cont_answers = answers.get("containment_eradication_recovery", {})
    if cont_answers.get("cont_isolated"):
        lines.append(f"Isolation status: {cont_answers['cont_isolated']}")
    lines.append("")

    # IoC checklist (FR-4.5)
    lines.append("-" * 72)
    lines.append("4. INDICATORS OF COMPROMISE (IoC) CHECKLIST")
    lines.append("-" * 72)
    for ioc in scenario_data.get("typical_iocs", []):
        lines.append(f"  [ ] {ioc}")
    lines.append("")

    # Full phase-by-phase Q&A (FR-4.2, FR-4.3)
    lines.append("-" * 72)
    lines.append("5. NIST INCIDENT RESPONSE PHASES")
    lines.append("-" * 72)
    for phase in NIST_PHASES:
        lines.append(f"\n{PHASE_TITLES[phase]}")
        lines.append("~" * len(PHASE_TITLES[phase]))
        phase_answers = answers.get(phase, {})
        questions = get_questions_for_phase(phase)
        if not phase_answers:
            lines.append("  (No answers recorded for this phase.)")
            continue
        for q in questions:
            ans = phase_answers.get(q["id"], "(not answered)")
            lines.append(f"  Q: {q['text']}")
            lines.append(f"  A: {ans}")
    lines.append("")

    # Recommended actions per NIST CSF function (FR-4.5)
    lines.append("-" * 72)
    lines.append("6. RECOMMENDED ACTIONS — NIST CSF FUNCTIONS")
    lines.append("-" * 72)
    csf = scenario_data.get("nist_csf_actions", {})
    csf_order = ["identify", "protect", "detect", "respond", "recover"]
    for func in csf_order:
        if func in csf:
            lines.append(f"\n{func.upper()}:")
            lines.append(f"  {csf[func]}")
    lines.append("")

    lines.append("=" * 72)
    lines.append("END OF REPORT")
    lines.append("=" * 72)

    return "\n".join(lines)


def build_filename(scenario_data, incident_date=None):
    """
    Build the report filename following the convention
    incident_TYPE_DATE.txt (FR-4.6).

    Args:
        scenario_data (dict): The scenario template (must include 'name').
        incident_date (str): ISO date string; defaults to today.

    Returns:
        str: Filename, e.g. 'incident_DDoS_2025-06-20.txt'.
    """
    if incident_date is None:
        incident_date = datetime.now().strftime("%Y-%m-%d")
    type_part = _safe_filename_part(scenario_data["name"].split("/")[0].split("(")[0])
    return f"incident_{type_part}_{incident_date}.txt"
