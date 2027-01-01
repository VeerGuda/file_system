# File Cleanup & System Diagnostics

Evidence-based system diagnostics, storage intelligence, and safe reversible maintenance engine in Python.

Read-only by default. Every cleanup action is classified, scored, previewed, revalidated immediately before execution, logged atomically, and reversible where supported.

---

## Architecture & Pipeline

```mermaid
flowchart TD
    A["OS Collectors<br/>macOS (System_Inspector) · Windows (collectors/windows)"] --> B["Unified Snapshot & Session<br/>models/snapshot.py · scan_session.py"]
    B --> C["Analyzers<br/>Performance · Security · App Manager"]
    B --> D["Cleanup Intelligence<br/>Classify · 18 Recipes · Tier A-D Policy · Score"]
    D --> E["Action Planner<br/>Actions/planner.py"]
    E --> F["5-Gate Validator + Live Process Check<br/>Actions/validator.py"]
    F --> G{"Mode"}
    G -->|"Default / --dry-run"| H["Read-Only Report / Preview<br/>CLI · JSON · Textual TUI"]
    G -->|"Opt-in --execute / TUI Confirm"| I["Reversible Executor + Lock + Journal<br/>Actions/executor.py"]
    I --> J["History, Recovery & SQLite Telemetry<br/>history.py · recovery.py · telemetry_store.py"]
    J --> K["Conflict-Safe Undo<br/>Actions/undo.py"]
```

---

## Implemented Capabilities

### 1. System Health & Performance Diagnostics
- **Telemetry:** Multi-sample CPU (sustained load vs. transient spike), OS memory pressure (`normal`/`warn`/`critical`), swap/pageouts, disk capacity & I/O, uptime, hardware/OS specs, battery, thermal throttling, and process trees. Unavailable metrics remain `None`.
- **Epistemic Tagging:** Every finding is classified as `[CONFIRMED]`, `[SUSPECTED]`, or `[OBSERVATION]`. Contextual signals (long uptime, process sprawl, transient CPU spikes, unsigned apps, Rosetta) are never escalated to confirmed problems.

### 2. Evidence-Based Cleanup Intelligence
- **16-Category Classifier & 4-Tier Safety Policy:** Distinguishes reconstructible caches/temp/logs (Tier A), reviewable installers/Trash/unused apps (Tier B), persistent state like `Application Support` and Docker volumes (Tier C, review-only), and protected system/personal/credential paths (Tier D, blocked).
- **18 Documented Vendor & Dev Recipes (`cleaners/`):** Homebrew (`brew cleanup`), npm (`npm cache verify`), pip, Docker (separating build cache from persistent volumes), Xcode DerivedData/Simulators, uv, pnpm, Yarn, Gradle, Maven, Cargo, CocoaPods, plus orphaned cache detection.
- **Additional Read-Only Scanners:** Review-only abandoned development environments (`Analysis/dev_environments.py`) and staged, APFS-dataless-safe duplicate file detection (`Analysis/duplicates.py`).
- **Disk-Pressure Scoring:** Normalizes `confidence`, `risk`, `benefit` (weighted by free disk pressure), and `actionability` into 4 buckets: `Actionable`, `Review`, `Informational`, `Blocked`.

### 3. Application Manager (`Analysis/app_manager.py`)
- Unifies app identity, install path, storage breakdown (`app_size`, `cache_size`, persistent `associated_data`), running processes/PIDs, CPU/RAM usage, startup entries/services, signature status, and informational uninstall hints.
- Enforces `disposable=False` on `Application Support` and persistent data paths.

### 4. Security & Configuration Audit (`Analysis/security.py`)
- **macOS:** SIP, FileVault, Gatekeeper, Application Firewall, code-signing checks, orphaned/unusual startup entries, Rosetta detection.
- **Windows (Read-Only):** Microsoft Defender status and recent threat detections (`Get-MpThreatDetection`), Windows Firewall, BitLocker, UAC, and System/Application Event Log errors.

### 5. Safe Execution, History, Recovery & Telemetry
- **Reversible Actions Only (No Permanent Deletion):** `move_to_trash`, `quarantine_file` (`~/.file_cleanup/quarantine/`), `clear_cache` (backed up), `disable_startup` (plist backup), and allowlisted `native_cleanup` (`subprocess.run(..., shell=False)` with timeouts; never defaults to `--force`/`--volumes`/`--all`).
- **Pre-Execution Validation:** Checks path existence, drift, symlinks/traversal, Tier-D protection, session expiration, and live running-app state (TOCTOU guard) under a cross-platform file lock (`fcntl`/`msvcrt`) with pre-mutation journaling.
- **Honest Storage Accounting:** Same-volume reversible moves report `actual_recovered_bytes = 0` (staged for undo); `native_cleanup` measures before/after volume free space via `os.statvfs`.
- **Conflict-Safe Undo & Local Trends:** 9-gate undo (`Actions/undo.py`), recovery storage inspection (`Actions/recovery.py`), and local SQLite longitudinal trend storage (`~/.file_cleanup/telemetry.db`, `0o600`, no personal file paths stored).

### 6. Interfaces & Benchmarking
- **CLI (`main.py`):** Full read-only reporting, `--quick`/`--deep` scan modes, saved scan sessions, `--json` export, `--apps`/`--app`, `--trends`, `--recovery`, `--duplicates`, `--dev-envs`, `--dry-run`, opt-in `--execute`, and `--undo`.
- **Interactive TUI (`ui/tui.py`):** 6-tab Textual interface (`Overview`, `Performance`, `Storage Cleanup`, `Applications`, `Security`, `History & Recovery`) backed by a UI-agnostic controller (`ui/controller.py`).
- **Benchmarks (`benchmarks/`):** Per-stage wall time, CPU time, traced heap, RSS, and baseline comparisons.

---

## Platform Support

| Platform | Diagnostics & Analysis | Cleanup Execution |
|---|---|---|
| **macOS** | Full read-only collectors (`System_Inspector/`, `collectors/macos/`) | Opt-in reversible execution + undo (`Actions/`) |
| **Windows** | Read-only collectors via CIM/PowerShell/Registry (`collectors/windows/`) + independent Tier-D policy (`Analysis/windows_policy.py`) | Blocked in code (`read-only mode`) until live Windows verification |

---

## Repository Layout

```text
├── System_Inspector/   # macOS system, process, startup, software, file & cache collectors
├── collectors/         # Cross-platform PlatformCollector interface + macOS/Windows backends
├── models/             # Snapshot, recommendation, candidate, scan session, SQLite telemetry store
├── Analysis/           # Performance, security, cleanup, policy, scoring, recipes, app manager, duplicates
├── cleaners/           # Vendor-native & developer tool probes (Homebrew, npm, pip, Docker, Xcode, etc.)
├── Actions/            # Planner, 5-gate validator, lock, executor, history, recovery, undo
├── ui/                 # Framework-agnostic MaintenanceController + 6-tab Textual TUI
├── benchmarks/         # Per-stage scan profiler and comparison harness
├── tests/              # 1,611 isolated pytest unit & headless TUI tests
└── main.py             # CLI & TUI entry point
```

---

## Setup & Usage

Requires Python 3.10+. Core CLI uses the Python standard library; the interactive TUI requires `textual`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt textual
```

### Common Commands

```bash
# Read-only scans (quick or deep)
.venv/bin/python main.py --scan --quick
.venv/bin/python main.py --scan --deep

# Launch interactive 6-tab TUI
.venv/bin/python main.py --tui

# Application Manager & longitudinal trends (read-only)
.venv/bin/python main.py --apps
.venv/bin/python main.py --app "Google Chrome"
.venv/bin/python main.py --trends

# Preview planned actions (no filesystem changes)
.venv/bin/python main.py --dry-run

# Opt-in execution & undo (using a saved scan session)
.venv/bin/python main.py --execute <action_id> --session <session_id>
.venv/bin/python main.py --history
.venv/bin/python main.py --recovery
.venv/bin/python main.py --undo-last

# Per-stage scan performance benchmark (read-only)
.venv/bin/python -m benchmarks.scan_performance --mode quick --workers 4

# Run automated test suite
.venv/bin/python -m pytest -ra
```

---

## Safety Guarantees

1. **Read-only default:** Scans, previews, `--apps`, `--trends`, `--recovery`, `--duplicates`, and `--dev-envs` never modify files.
2. **No permanent deletion:** File actions move targets to Trash, quarantine, or backup directories with undo metadata.
3. **Strict command safety:** No `shell=True`, no dynamic shell construction from text, allowlisted vendor executables only, bounded timeouts.
4. **Symlink & path hardening:** Refuses symlinks, traversal (`..`), protected OS/personal directories, and symlinked `~/.file_cleanup` state files.
5. **No auto-killing apps:** Active-app caches are blocked until the user closes the application.

---

## Copyright & Third-Party Notices

Copyright © 2026–2027 Veer Guda. All rights reserved.

This project uses the following third-party open-source packages (licensed separately by their respective authors):
- **Textual** & **Rich** (MIT License) — interactive terminal UI (`ui/tui.py`)
- **pytest** (MIT License) — automated testing (`tests/`)
