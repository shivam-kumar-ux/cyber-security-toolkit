# Personal Cyber Security Toolkit

A free, offline, menu-driven CLI tool that bundles four practical cybersecurity utilities into one Python program — built to run on **Windows, Linux, and Android (Termux/Pydroid 3)** with zero paid dependencies.

> Built as a portfolio project applying CIA Triad principles, hashing, email security, and the NIST Incident Response framework to real, everyday security problems.

---

## Demo Output

```
======================================================================
                   PERSONAL CYBER SECURITY TOOLKIT
======================================================================

  [1] Password Checker + Generator
      Score a password's strength, see brute-force crack times,
      check it against a common-password list, and generate a
      strong random password.

  [2] File Integrity Monitor
      Create a SHA-256 hash baseline of a folder, then watch it for
      new, deleted, or modified files over time.

  [3] Phishing Email Analyser
      Paste raw email headers and get a 0-100 phishing risk score
      with a plain-English explanation of every red flag found.

  [4] NIST Incident Response Report Generator
      Pick an attack scenario, answer guided questions for each
      NIST IR phase, and auto-generate a formatted incident report.

  [0] Exit

Select a module (0-4): 1

Select an option: 2
Password length (12-32, default 16): 16

Generated password:
  TgVGv)8ND}aG}TbA

This password was generated using Python's 'secrets' module
(cryptographically secure) and was not saved anywhere.
```

---

## Features

| Module | What It Does |
|--------|---------------|
| **1. Password Checker + Generator** | Scores any password 0-100 across length, character variety, and weak patterns; shows brute-force crack time under 3 real-world attack speeds (online, fast GPU, slow bcrypt hash); checks it against a 100+ entry common-password wordlist; generates cryptographically secure random passwords (12-32 chars). |
| **2. File Integrity Monitor (FIM)** | Creates a SHA-256 hash baseline of every file in a folder; watch mode re-scans on a configurable interval and detects new, deleted, or modified files; logs every alert to a timestamped log file. |
| **3. Phishing Email Header Analyser** | Parses raw email headers (From, Reply-To, SPF, DKIM, DMARC, Received chain, etc.); runs 10 red-flag checks; returns a 0-100 risk score with a plain-English explanation for every flag; saves a dated report. |
| **4. NIST Incident Response Report Generator** | Walks through all 4 NIST IR phases (Preparation, Detection & Analysis, Containment/Eradication/Recovery, Post-Incident) for 5 attack scenarios (DDoS, Ransomware, Phishing, Data Breach, SYN Flood); auto-generates a complete formatted report including an IoC checklist and NIST CSF (Identify/Protect/Detect/Respond/Recover) recommendations. |

**No internet required. No data ever leaves your device. Passwords are never written to disk.**

---

## Platform Support

| Platform | Status | Notes |
|----------|--------|-------|
| Windows 10+ | ✅ Fully supported | Tested via cmd / PowerShell |
| Linux / Kali Linux | ✅ Fully supported | Python 3 pre-installed on Kali |
| Android (Termux) | ✅ Fully supported | Install Termux from F-Droid, not Play Store |
| Android (Pydroid 3) | ✅ Fully supported | No terminal knowledge needed |

---

## Installation

### Requirements
- Python 3.8 or higher (3.11 recommended)
- 2 pip packages: `colorama`, `cryptography`
- Less than 5 MB disk space, 128 MB RAM minimum
- No internet required after initial install

### Windows

```bash
# 1. Download Python from python.org/downloads (tick "Add Python to PATH")
# 2. Verify installation
python --version

# 3. Set up the project
mkdir cyber_toolkit
cd cyber_toolkit
pip install colorama cryptography

# 4. Run
python main.py
```

### Linux / Kali Linux

```bash
# Python 3 is pre-installed on Kali. Verify:
python3 --version

# Install pip if missing
sudo apt install python3-pip

# Set up the project
mkdir cyber_toolkit && cd cyber_toolkit
pip3 install colorama cryptography --break-system-packages

# Run
python3 main.py
```

### Android (Termux)

```bash
# 1. Install Termux from F-Droid (NOT Google Play - it's outdated there)
# 2. Update packages
pkg update && pkg upgrade

# 3. Install Python
pkg install python

# 4. Install packages
pip install colorama cryptography

# 5. Set up project and run
mkdir cyber_toolkit && cd cyber_toolkit
python main.py
```

Alternative for Android: **Pydroid 3** (Google Play Store) has a built-in editor and runs Python with a tap — no terminal needed.

### Smoke Test

Before running the toolkit, confirm your environment is ready:

```bash
python3 -c "import hashlib, json, re, os, email, datetime; print('Standard library OK')"
python3 -c "import colorama; print('colorama OK')"
python3 -c "from cryptography.hazmat.primitives import hashes; print('cryptography OK')"
```

All three lines should print `OK`.

---

## Usage Guide

Launch the toolkit:

```bash
python3 main.py        # Linux / Android (Termux)
python main.py         # Windows / Pydroid 3
```

Use the number keys to navigate the main menu and select a module (1-4), or `0` to exit. Inside any module, `0` returns you to the main menu without restarting the program.

- **Module 1**: Choose to check a password (input is hidden) or generate a new one.
- **Module 2**: Create a baseline for a folder first, then use "scan once" or "watch mode" to detect changes.
- **Module 3**: Paste raw email header text (from your email client's "view source" / "show original" option), then type `END` on its own line.
- **Module 4**: Pick an attack scenario, answer the guided multiple-choice questions, and a complete incident report is saved automatically.

All generated reports are saved to the `reports/` folder.

---

## Project Structure

```
cyber_toolkit/
├── main.py                       # Main menu (entry point)
├── utils.py                      # Shared helper functions
├── requirements.txt              # pip packages (colorama, cryptography)
├── README.md                     # This file
│
├── modules/
│   ├── password_checker.py       # Module 1: strength scorer + generator
│   ├── brute_force_estimator.py  # Module 1: crack time calculator
│   ├── dictionary_attack.py      # Module 1: wordlist check
│   ├── file_integrity.py         # Module 2: FIM baseline + watcher
│   ├── phishing_analyser.py      # Module 3: email header parser
│   └── nist_ir_generator.py      # Module 4: NIST IR report generator
│
├── data/
│   ├── wordlist.txt              # Common passwords wordlist
│   ├── scenarios.json            # NIST IR scenario templates
│   └── fim_baseline.json         # Generated by Module 2 (auto-created)
│
├── reports/                      # All generated reports (auto-created)
│
└── tests/
    ├── test_password.py
    ├── test_fim.py
    ├── test_phishing.py
    ├── test_nist_ir.py
    └── sample_email_header.txt
```

## Syllabus Mapping (NIELIT Cybersecurity & Ethical Hacking)

| Module | Week / Topic |
|--------|--------------|
| Module 1 — Password Checker | Week 1: CIA Triad (Confidentiality), Authentication |
| Module 2 — File Integrity Monitor | Week 3: CIA Triad (Integrity), Hashing |
| Module 3 — Phishing Analyser | Week 4: Social Engineering, Email Security |
| Module 4 — NIST IR Generator | Week 6: Incident Response, NIST Framework |

## Running Tests

```bash
python3 tests/test_password.py
python3 tests/test_fim.py
python3 tests/test_phishing.py
python3 tests/test_nist_ir.py
```

---

## Ethical Disclaimer

This tool is for **personal use and education only**. It is designed to analyse passwords, files, and emails that belong to **you**, on devices **you** own.

- Do **not** use the dictionary check (Module 1) against credentials you don't own — unauthorised access is illegal under India's IT Act 2000, Section 66.
- Do **not** monitor files on someone else's device without consent (Module 2).
- Do **not** analyse intercepted email headers (Module 3) — only emails sent to you.
- If you discover a real vulnerability while using this tool, follow **responsible disclosure**: report it to the organisation, don't exploit it, and give them reasonable time (standard: 90 days) to fix it before going public.

See the full project planning document for detailed legal and ethical guidance.

## License

MIT License — free to use, learn from, and modify. See `LICENSE` for full terms.
