# File Cleanup Project — Next Phase Roadmap

Aligned to the current repository at commit `0caf4e4` (`main`, 1,162 passing tests).

## Standing Rules
- Default CLI (`--scan`, `--dry-run`, `--actions`, `--history`, `--recovery`) remains strictly read-only.
- Never permanently delete user files (`rm -rf` / `shutil.rmtree` on user targets prohibited).
- Keep `main` linear, commit locally with concise messages (no stage numbers), push only after user approval, and never edit `README`.
- Stop after each milestone/part, run `.venv/bin/python -m pytest -ra`, and present findings before moving on.

## Milestones

### Milestone 1 — Baseline, Honest Storage Accounting & Execution Hardening
- Add `benchmarks/` (`scan_performance.py`, `cleanup_effectiveness.py`, `comparison.py`, `fixtures/labeled_review_template.json`) and record a real-world baseline scan profile.
- Separate `immediate_reclaim_bytes` (vendor-native frees) from `staged_for_undo_bytes` (same-volume reversible moves) across `Analysis/cleanup.py`, `Actions/planner.py`, and `main.py`.
- Add `fcntl.flock` action locking and pre-mutation action journal states (`planned`, `validated`, `executing`, `completed`, `failed`, `partially_completed`, `undoing`, `undone`, `recovery_required`) across `Actions/history.py`, `Actions/executor.py`, and `Actions/undo.py`.
- Add `tests/test_failure_recovery.py` (`ENOSPC`, `PermissionError`, lock contention, interrupted journal recovery, partial vendor failures) and `tests/test_benchmarks.py`.

### Milestone 2 — Scan Performance Optimization
- Eliminate redundant directory measurements (`files.py` vs `cleaners/`) and duplicate `build_application_inventory` startup entries (`models/snapshot.py`).
- Benchmark bounded concurrency on independent read-only collectors/probes.
- Add selective metadata caching (`~/.file_cleanup/metadata_cache.json`, `0o600`, never used by `Actions/validator.py`).
- Implement `--quick` and `--deep` scan modes and compare before/after timings against the M1 baseline.

### Milestone 3 — Scan Sessions & Recovery Manager
- Add `models/scan_session.py` (`~/.file_cleanup/sessions/<id>.json`, `0o600`, TTL expiration, live revalidation on use).
- Upgrade `Actions/validator.py` Gate 5 with live targeted running-app re-checks so apps restarted after scanning are caught.
- Support multi-action `--execute` from a saved session without full rescans, with separate confirmation wording for non-reversible `native_cleanup`.
- Add `Actions/recovery.py` and `--recovery` to report all undo-retained storage across `.Trash`, `quarantine/`, `cache_backup/`, `disabled_startup/`, and `startup_backups/`.

### Milestone 4 — Developer Cleanup Recipes & Duplicate File Detection
- Add documented recipes/cleaners for Xcode, `uv`, `pnpm`, `yarn`, Gradle/Maven, Cargo, and CocoaPods.
- Add review-only abandoned dev-environment detection (`Analysis/dev_environments.py`) requiring manifest + staleness + process + git evidence.
- Deepen orphaned app data linking while keeping unknown `Application Support` strictly Tier C review-only.
- Add staged read-only duplicate detection (`Analysis/duplicates.py`: size -> partial hash -> SHA-256 -> verify, skipping hard links, symlinks, and APFS cloud-only dataless files).

### Milestone 5 — Interactive Terminal UI (after M1–M4 evaluation)
- Optional `tui/` consuming scan sessions, planner, validator, executor, recovery, and undo with zero duplicated cleanup logic.

### Milestone 6 — Windows Read-Only Platform
- Incremental `collectors/` abstraction (`collectors/macos/` shim + `collectors/windows/`), Windows protection policy, read-only diagnostics, and Windows benchmarking before any reversible Windows actions.
