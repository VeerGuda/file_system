# File Cleanup & System Diagnostics

Evidence based system diagnostics, storage intelligence, and reversible maintenance engine in Python.

## System Functions

* **System Health & Performance:** Multi sample CPU, OS memory pressure, swap, disk I/O, uptime, hardware, battery, thermal status, and process trees with epistemic tags (`[CONFIRMED]`, `[SUSPECTED]`, `[OBSERVATION]`).
* **Cleanup Intelligence:** 16 category classifier, 4 tier safety policy, disk pressure scoring, 18 vendor and developer recipes (`cleaners/`), abandoned dev environment detection, and staged duplicate scanning.
* **Application Manager:** Unified view of installed apps, storage footprint, caches, persistent app data, running processes, startup entries, signatures, and uninstall hints.
* **Security Audit:** macOS posture (SIP, FileVault, Gatekeeper, Firewall, code signing, Rosetta) and Windows telemetry (Defender status and detections, Firewall, BitLocker, UAC, Event Logs).
* **Safe Execution & History:** Reversible file moves (Trash, quarantine, cache/startup backups), allowlisted vendor commands, 5 gate validation, file locking, journaling, conflict safe undo, and local SQLite trend storage.
* **Interfaces & Benchmarks:** CLI (`main.py`), 6 tab Textual TUI (`ui/tui.py`) over a shared controller (`ui/controller.py`), and per stage performance benchmarks (`benchmarks/`).

## Platform Support

| Platform | Diagnostics & Analysis | Cleanup Execution |
|---|---|---|
| **macOS** | Full collectors (`System_Inspector/`, `collectors/macos/`) | Reversible execution and undo (`Actions/`) |
| **Windows** | Collectors via CIM, PowerShell, and Registry (`collectors/windows/`) with independent Tier D policy (`Analysis/windows_policy.py`) | Blocked in code until live Windows verification |

## Repository Layout

```text
System_Inspector/   macOS system, process, startup, software, file, and cache collectors
collectors/         Cross platform PlatformCollector interface plus macOS and Windows backends
models/             Snapshot, recommendation, candidate, scan session, and SQLite telemetry store
Analysis/           Performance, security, cleanup, policy, scoring, recipes, app manager, duplicates
cleaners/           Vendor and developer tool probes (Homebrew, npm, pip, Docker, Xcode, etc.)
Actions/            Planner, 5 gate validator, lock, executor, history, recovery, undo
ui/                 Framework agnostic MaintenanceController and 6 tab Textual TUI
benchmarks/         Per stage scan profiler and comparison harness
tests/              1,611 isolated pytest unit and headless TUI tests
main.py             CLI and TUI entry point
```

## Setup & Usage

Requires Python 3.10+. Core CLI uses the Python standard library; the TUI requires `textual`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt textual
```

```bash
# Scans (quick or deep)
.venv/bin/python main.py --scan --quick
.venv/bin/python main.py --scan --deep

# Interactive 6 tab TUI
.venv/bin/python main.py --tui

# Application Manager and trends
.venv/bin/python main.py --apps
.venv/bin/python main.py --app "Google Chrome"
.venv/bin/python main.py --trends

# Preview, execute, and undo
.venv/bin/python main.py --dry-run
.venv/bin/python main.py --execute <action_id> --session <session_id>
.venv/bin/python main.py --history
.venv/bin/python main.py --recovery
.venv/bin/python main.py --undo-last

# Benchmark and test suite
.venv/bin/python -m benchmarks.scan_performance --mode quick --workers 4
.venv/bin/python -m pytest -ra
```

## Safety Guarantees

1. **No permanent deletion:** File actions move targets to Trash, quarantine, or backup directories with undo metadata.
2. **Command safety:** No `shell=True`, allowlisted vendor executables only, and bounded timeouts.
3. **Path hardening:** Refuses symlinks, path traversal (`..`), protected OS and personal directories, and symlinked state files.
4. **Active app protection:** Caches belonging to running apps are blocked until the user closes the application.

## System Architecture

```mermaid
flowchart TD
    A["OS Collectors<br/>macOS (System_Inspector) · Windows (collectors/windows)"] --> B["Unified Snapshot & Session<br/>models/snapshot.py · scan_session.py"]
    B --> C["Analyzers<br/>Performance · Security · App Manager"]
    B --> D["Cleanup Intelligence<br/>Classify · 18 Recipes · Tier A to D Policy · Score"]
    D --> E["Action Planner<br/>Actions/planner.py"]
    E --> F["5 Gate Validator + Live Process Check<br/>Actions/validator.py"]
    F --> G{"Mode"}
    G -->|"Default / --dry-run"| H["Report / Preview<br/>CLI · JSON · Textual TUI"]
    G -->|"--execute / TUI Confirm"| I["Reversible Executor + Lock + Journal<br/>Actions/executor.py"]
    I --> J["History, Recovery & SQLite Telemetry<br/>history.py · recovery.py · telemetry_store.py"]
    J --> K["Conflict Safe Undo<br/>Actions/undo.py"]
```

## Copyright & Third Party Notices

Copyright © 2026, 2027 Veer Guda. All rights reserved.

Third party open source packages (licensed separately by their respective authors):
* **Textual** & **Rich** (MIT License): interactive terminal UI (`ui/tui.py`)
* **pytest** (MIT License): automated testing (`tests/`)
