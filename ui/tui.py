"""
ui/tui.py

Interactive Terminal User Interface (Textual) for the System Cleanup &
Diagnostics Engine.

Architecture & Safety invariants:
- Consumes `ui.controller.MaintenanceController` directly — ZERO duplicated
  cleanup, validation, execution, or undo business logic.
- Read-only by default (`auto_scan=False` by default so startup is instant
  and automated pilot tests are deterministic).
- Blocked, review-only, and informational candidates can NEVER be selected
  or executed.
- "Select Safe Reversible" ONLY selects `default_selectable=True` candidates
  and NEVER selects irreversible vendor operations.
- Execution and Undo always require explicit confirmation via modal dialogs.
"""

from __future__ import annotations

import math
import threading
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from rich.markup import escape as _rich_escape
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Label,
    Static,
    TabbedContent,
    TabPane,
)

from Analysis.app_manager import ApplicationProfile
from ui.controller import (
    CandidateRow,
    MaintenanceController,
    ScanState,
    SelectionSummary,
)

_FINDING_TYPE_TAGS: Dict[str, str] = {
    "confirmed_problem": "[CONFIRMED]",
    "suspected_cause": "[SUSPECTED]",
    "observation": "[OBSERVATION]",
}

_BUCKET_LABELS: Dict[str, str] = {
    "high_priority_actionable": "Actionable",
    "review": "Review",
    "informational": "Info",
    "blocked": "Blocked",
}

_SECURITY_POSTURE_LABELS: Tuple[Tuple[str, str], ...] = (
    ("sip", "SIP"),
    ("filevault", "FileVault"),
    ("gatekeeper", "Gatekeeper"),
    ("firewall", "Firewall"),
    ("defender_realtime", "Defender"),
    ("windows_firewall", "Firewall"),
    ("bitlocker", "BitLocker"),
    ("uac_enabled", "UAC"),
)


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return _rich_escape(str(value))


def _cell(value: Any) -> Text:
    return Text("" if value is None else str(value))


def _format_bytes(bytes_val: Any) -> str:
    if bytes_val is None or isinstance(bytes_val, bool):
        return "0 B"
    try:
        val = float(bytes_val)
    except (TypeError, ValueError):
        return "0 B"
    if not math.isfinite(val) or val <= 0:
        return "0 B"
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.1f} MB"
    if val >= 1024:
        return f"{val / 1024:.1f} KB"
    return f"{int(round(val))} B"


def _format_signed_bytes(bytes_val: Any) -> str:
    if bytes_val is None or isinstance(bytes_val, bool):
        return "0 B"
    try:
        val = float(bytes_val)
    except (TypeError, ValueError):
        return "0 B"
    if not math.isfinite(val) or val == 0:
        return "0 B"
    sign = "+" if val > 0 else "-"
    return f"{sign}{_format_bytes(abs(val))}"


def _extract_bytes(mapping: Dict[str, Any], bytes_key: str, gb_key: str) -> int:
    raw = mapping.get(bytes_key)
    if raw is not None and not isinstance(raw, bool) and isinstance(raw, (int, float)):
        return max(0, int(round(raw)))
    gb = mapping.get(gb_key)
    if gb is not None and not isinstance(gb, bool) and isinstance(gb, (int, float)):
        return max(0, int(round(float(gb) * (1024 ** 3))))
    return 0


def _finding_type_tag(finding_type: Any) -> str:
    if not isinstance(finding_type, str):
        return "[OBSERVATION]"
    return _FINDING_TYPE_TAGS.get(finding_type.strip().lower(), "[OBSERVATION]")


def _format_score(score: Optional[float]) -> str:
    if score is None or not math.isfinite(score):
        return "-"
    return f"{score:.2f}"


def _truncate(text: Any, limit: int) -> str:
    raw = str(text or "").replace("\n", " ").strip()
    if len(raw) <= limit:
        return raw
    return raw[: max(1, limit - 1)] + "…"


class PreviewModal(ModalScreen[None]):
    """Read-only modal displaying dry-run action previews from MaintenanceController."""

    BINDINGS = [Binding("escape", "close_modal", "Close")]

    def __init__(
        self,
        previews: List[Dict[str, Any]],
        summary: SelectionSummary,
    ) -> None:
        super().__init__()
        self._previews = previews
        self._summary = summary

    def compose(self) -> ComposeResult:
        lines: List[str] = [
            f"[bold]Dry-Run Preview ({len(self._previews)} action(s))[/bold]",
            (
                f"Selected candidate size: {_format_bytes(self._summary.selected_candidate_bytes)} "
                "(NOT guaranteed recovered disk space)"
            ),
            f"Staged for Undo (same volume): {_format_bytes(self._summary.staged_for_undo_bytes)}",
            f"Approx. Immediate Vendor Reclaim: ~{_format_bytes(self._summary.immediate_vendor_reclaim_bytes)}",
            "",
        ]
        if self._summary.irreversible_count > 0:
            lines.append(
                f"[bold red]WARNING: {self._summary.irreversible_count} irreversible action(s) included.[/bold red]"
            )
            lines.append("")

        if not self._previews:
            lines.append("No executable actions to preview.")
        else:
            for idx, item in enumerate(self._previews, 1):
                status = "[green]VALID[/green]" if item.get("valid") else "[red]INVALID[/red]"
                rev = "Reversible" if item.get("reversible") else "[bold red]IRREVERSIBLE[/bold red]"
                lines.append(
                    f"{idx}. [bold]{_esc(item.get('action_id'))}[/bold] | "
                    f"{_esc(item.get('action_type'))} | {status} | {rev} | "
                    f"Est: {_format_bytes(item.get('estimated_reclaim_bytes', 0))}"
                )
                lines.append(f"   Target: {_esc(item.get('target'))}")
                msg = item.get("dry_run_message") or item.get("reason") or ""
                if msg:
                    lines.append(f"   Detail: {_esc(msg)}")
                lines.append("")

        with Vertical(classes="modal-dialog"):
            yield Label("Dry-Run Action Preview (Read-Only)", classes="modal-title")
            with VerticalScroll(classes="modal-scroll"):
                yield Static("\n".join(lines), id="preview-modal-body")
            with Horizontal(classes="modal-buttons"):
                yield Button("Close", id="btn-close-preview", variant="primary")

    def action_close_modal(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-preview":
            self.dismiss(None)


class ConfirmExecuteModal(ModalScreen[bool]):
    """Confirmation modal listing exact actions before real execution."""

    BINDINGS = [Binding("escape", "cancel_modal", "Cancel")]

    def __init__(
        self,
        summary: SelectionSummary,
        rows: List[CandidateRow],
    ) -> None:
        super().__init__()
        self._summary = summary
        self._rows = rows

    def compose(self) -> ComposeResult:
        lines: List[str] = [
            f"[bold]You are about to execute {self._summary.selected_count} approved action(s).[/bold]",
            (
                f"Selected candidate size: {_format_bytes(self._summary.selected_candidate_bytes)} "
                "(NOT guaranteed recovered disk space)"
            ),
            f"Staged for Undo (stays on same volume): {_format_bytes(self._summary.staged_for_undo_bytes)}",
            f"Approx. Immediate Vendor Reclaim: ~{_format_bytes(self._summary.immediate_vendor_reclaim_bytes)}",
            "",
        ]
        if self._summary.irreversible_count > 0:
            lines.append(
                f"[bold red]WARNING: {self._summary.irreversible_count} IRREVERSIBLE action(s) selected! "
                "Vendor-native cleanup operations CANNOT be undone.[/bold red]"
            )
            lines.append("")

        for idx, row in enumerate(self._rows, 1):
            rev = "Reversible" if row.reversible else "[bold red]IRREVERSIBLE[/bold red]"
            lines.append(
                f"{idx}. [bold]{_esc(row.action_id)}[/bold] | {_esc(row.action_type)} | "
                f"{rev} | {_format_bytes(row.estimated_reclaim_bytes)}"
            )
            lines.append(f"   Target: {_esc(row.target)}")

        confirm_variant = "error" if self._summary.irreversible_count > 0 else "warning"
        with Vertical(classes="modal-dialog"):
            yield Label("Confirm Action Execution", classes="modal-title")
            with VerticalScroll(classes="modal-scroll"):
                yield Static("\n".join(lines), id="confirm-execute-body")
            with Horizontal(classes="modal-buttons"):
                yield Button("Confirm Execute", id="btn-confirm-execute", variant=confirm_variant)
                yield Button("Cancel", id="btn-cancel-modal", variant="default")

    def action_cancel_modal(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-confirm-execute":
            self.dismiss(True)
        elif event.button.id == "btn-cancel-modal":
            self.dismiss(False)


class ConfirmUndoModal(ModalScreen[bool]):
    """Confirmation modal before restoring a previously executed reversible action."""

    BINDINGS = [Binding("escape", "cancel_modal", "Cancel")]

    def __init__(self, title: str, detail_lines: List[str]) -> None:
        super().__init__()
        self._title = title
        self._detail_lines = detail_lines

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-dialog"):
            yield Label(self._title, classes="modal-title")
            with VerticalScroll(classes="modal-scroll"):
                yield Static("\n".join(self._detail_lines), id="confirm-undo-body")
            with Horizontal(classes="modal-buttons"):
                yield Button("Confirm Undo", id="btn-confirm-undo", variant="primary")
                yield Button("Cancel", id="btn-cancel-undo", variant="default")

    def action_cancel_modal(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-confirm-undo":
            self.dismiss(True)
        elif event.button.id == "btn-cancel-undo":
            self.dismiss(False)


class MaintenanceApp(App[None]):
    """Interactive Textual TUI backed exclusively by MaintenanceController."""

    TITLE = "System Cleanup & Diagnostics"
    SUB_TITLE = "Read-only by default • Opt-in reversible cleanup"

    CSS = """
    Screen {
        layout: vertical;
    }

    #main-tabs {
        height: 1fr;
    }

    #overview-actions, #cleanup-filters, #cleanup-actions, #history-actions {
        height: auto;
        padding: 0 1;
        margin-bottom: 1;
        align-vertical: middle;
    }

    #overview-actions Button, #cleanup-filters Button, #cleanup-actions Button, #history-actions Button {
        margin-right: 1;
    }

    #scan-status {
        margin-left: 1;
        content-align-vertical: middle;
        height: 3;
    }

    .panel {
        border: round $primary;
        padding: 1;
        margin: 0 1 1 1;
        height: auto;
    }

    .banner {
        border: round $accent;
        padding: 0 1;
        margin: 0 1 1 1;
        height: auto;
    }

    .section-title {
        margin: 0 1;
        text-style: bold;
    }

    DataTable {
        height: 1fr;
        min-height: 8;
        margin: 0 1 1 1;
    }

    #cleanup-detail-scroll, #app-detail-scroll {
        height: 12;
        margin: 0 1;
    }

    ModalScreen {
        align: center middle;
    }

    .modal-dialog {
        width: 85%;
        max-width: 100;
        height: 80%;
        max-height: 32;
        border: thick $primary;
        background: $surface;
        padding: 1 2;
    }

    .modal-title {
        text-style: bold;
        margin-bottom: 1;
    }

    .modal-scroll {
        height: 1fr;
        border: round $panel;
        padding: 1;
        margin-bottom: 1;
    }

    .modal-buttons {
        height: auto;
        align-horizontal: right;
    }

    .modal-buttons Button {
        margin-left: 1;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("r", "quick_scan", "Quick Scan"),
        Binding("d", "deep_scan", "Deep Scan"),
        Binding("space", "toggle_selection", "Toggle Select"),
        Binding("p", "preview_selected", "Preview"),
        Binding("1", "switch_tab('tab-overview')", "Overview", show=False),
        Binding("2", "switch_tab('tab-performance')", "Performance", show=False),
        Binding("3", "switch_tab('tab-cleanup')", "Cleanup", show=False),
        Binding("4", "switch_tab('tab-apps')", "Apps", show=False),
        Binding("5", "switch_tab('tab-security')", "Security", show=False),
        Binding("6", "switch_tab('tab-history')", "History", show=False),
    ]

    def __init__(
        self,
        controller: Optional[MaintenanceController] = None,
        initial_session_id: Optional[str] = None,
        initial_mode: str = "quick",
        include_vendor_probes: bool = True,
        record_telemetry: bool = True,
        auto_scan: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.controller = controller or MaintenanceController()
        self.initial_session_id = initial_session_id
        self.initial_mode = initial_mode if initial_mode in ("quick", "deep") else "quick"
        self.include_vendor_probes = include_vendor_probes
        self.record_telemetry = record_telemetry
        self.auto_scan = auto_scan

        self.scan_state: Optional[ScanState] = None
        self.selected_action_ids: Set[str] = set()
        self.active_bucket_filter: Optional[str] = None
        self._filtered_candidates: List[CandidateRow] = []
        self._app_profiles: List[ApplicationProfile] = []
        self._history_records: List[Dict[str, Any]] = []
        self._recovery_data: Dict[str, Any] = {}

        self._busy: bool = False
        self._cancel_event: threading.Event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent(id="main-tabs"):
            # 1. Overview
            with TabPane("1. Overview", id="tab-overview"):
                with Horizontal(id="overview-actions"):
                    yield Button("Quick Scan", id="btn-quick-scan", variant="primary")
                    yield Button("Deep Scan", id="btn-deep-scan", variant="default")
                    yield Button("Cancel", id="btn-cancel", variant="error", disabled=True)
                    yield Label(
                        "Ready — run Quick Scan (r) or Deep Scan (d).",
                        id="scan-status",
                        markup=False,
                    )
                with VerticalScroll(id="overview-body"):
                    yield Static("No scan loaded yet.", id="overview-health", classes="panel")
                    yield Static("No findings yet.", id="overview-findings", classes="panel")
                    yield Static("No storage hygiene data yet.", id="overview-storage", classes="panel")
                    yield Static("No longitudinal trends yet.", id="overview-trends", classes="panel")

            # 2. Performance
            with TabPane("2. Performance", id="tab-performance"):
                yield Label("Epistemic Performance Findings", classes="section-title")
                yield DataTable(id="perf-findings-table", cursor_type="row")
                yield Label("Active Resource-Consuming Applications", classes="section-title")
                yield DataTable(id="perf-apps-table", cursor_type="row")

            # 3. Storage Cleanup
            with TabPane("3. Storage Cleanup", id="tab-cleanup"):
                with Horizontal(id="cleanup-filters"):
                    yield Button("All", id="cleanup-filter-all", variant="primary")
                    yield Button("Actionable", id="cleanup-filter-actionable")
                    yield Button("Review", id="cleanup-filter-review")
                    yield Button("Blocked", id="cleanup-filter-blocked")
                    yield Button("Informational", id="cleanup-filter-info")
                yield Static(
                    "Selected: 0 | Selected candidate size: 0 B (NOT guaranteed recovered disk space) | "
                    "Staged for Undo (stays on same volume): 0 B | Approx. Immediate Vendor Reclaim: ~0 B",
                    id="selection-summary",
                    classes="banner",
                )
                yield DataTable(id="cleanup-table", cursor_type="row")
                with Horizontal(id="cleanup-actions"):
                    yield Button("Toggle Select", id="btn-toggle-select")
                    yield Button("Select Safe Reversible", id="btn-select-safe", variant="primary")
                    yield Button("Clear Selection", id="btn-clear-select")
                    yield Button("Preview Selected", id="btn-preview")
                    yield Button("Execute Approved", id="btn-execute", variant="warning")
                with VerticalScroll(id="cleanup-detail-scroll"):
                    yield Static("Highlight a candidate to inspect target, evidence, and blockers.", id="cleanup-detail", classes="panel")

            # 4. Applications
            with TabPane("4. Applications", id="tab-apps"):
                yield Static("No application profiles loaded yet.", id="apps-summary", classes="banner")
                yield DataTable(id="apps-table", cursor_type="row")
                with VerticalScroll(id="app-detail-scroll"):
                    yield Static("Highlight an application to view paths, runtime, startup, and uninstall guidance.", id="app-detail", classes="panel")

            # 5. Security
            with TabPane("5. Security", id="tab-security"):
                yield Static("No OS security posture loaded yet.", id="security-posture", classes="panel")
                yield Label("Security & Configuration Findings", classes="section-title")
                yield DataTable(id="security-table", cursor_type="row")
                yield Label("Startup & Persistence Services", classes="section-title")
                yield DataTable(id="startup-table", cursor_type="row")

            # 6. History & Recovery
            with TabPane("6. History & Recovery", id="tab-history"):
                yield Static("Loading recovery & undo storage summary...", id="recovery-summary", classes="banner")
                yield DataTable(id="history-table", cursor_type="row")
                with Horizontal(id="history-actions"):
                    yield Button("Refresh", id="btn-refresh-history")
                    yield Button("Undo Selected", id="btn-undo-selected", variant="primary")
                    yield Button("Undo Last", id="btn-undo-last", variant="warning")
        yield Footer()

    def on_mount(self) -> None:
        self._init_tables()
        self.refresh_history_and_recovery()

        if self.initial_session_id:
            self._load_initial_session(self.initial_session_id)
        elif self.auto_scan:
            self.start_scan(self.initial_mode)

    def _init_tables(self) -> None:
        perf_findings = self.query_one("#perf-findings-table", DataTable)
        perf_findings.add_columns("Severity", "Type", "Title", "Reason")

        perf_apps = self.query_one("#perf-apps-table", DataTable)
        perf_apps.add_columns("App", "CPU%", "MEM%", "Procs", "Footprint")

        cleanup_table = self.query_one("#cleanup-table", DataTable)
        cleanup_table.add_columns(
            "Select", "Bucket", "Source", "Category", "Size", "Conf", "Risk", "Rev", "Action"
        )

        apps_table = self.query_one("#apps-table", DataTable)
        apps_table.add_columns(
            "Name", "Version", "Footprint", "Cache", "Persistent Data", "Running", "Startup", "Signature"
        )

        sec_table = self.query_one("#security-table", DataTable)
        sec_table.add_columns("Severity", "Type", "Title", "Detail")

        startup_table = self.query_one("#startup-table", DataTable)
        startup_table.add_columns("Label/Name", "Type", "Running", "Developer/Status")

        history_table = self.query_one("#history-table", DataTable)
        history_table.add_columns(
            "Timestamp", "Action ID", "Type", "Status", "Reversible", "Actual Recovered", "Target"
        )

    # ------------------------------------------------------------------
    # Thread-safe helpers & busy state
    # ------------------------------------------------------------------

    def _safe_call_from_thread(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        if not self.is_running:
            return
        try:
            self.call_from_thread(func, *args, **kwargs)
        except RuntimeError:
            pass

    def _set_busy(self, busy: bool, status_text: Optional[str] = None) -> None:
        self._busy = busy
        self.query_one("#btn-quick-scan", Button).disabled = busy
        self.query_one("#btn-deep-scan", Button).disabled = busy
        self.query_one("#btn-cancel", Button).disabled = not busy
        self.query_one("#btn-execute", Button).disabled = busy
        self.query_one("#btn-undo-selected", Button).disabled = busy
        self.query_one("#btn-undo-last", Button).disabled = busy
        if status_text is not None:
            self.query_one("#scan-status", Label).update(status_text)

    def _set_status(self, text: str) -> None:
        self.query_one("#scan-status", Label).update(text)

    # ------------------------------------------------------------------
    # Session & Scan loading
    # ------------------------------------------------------------------

    def _load_initial_session(self, session_id: str) -> None:
        self._set_status(f"Loading session {session_id}...")
        try:
            state = self.controller.load_session(session_id)
        except Exception as exc:
            self._set_status(f"Failed to load session {session_id}: {exc}")
            self.notify(
                f"Failed to load session '{session_id}': {exc}",
                severity="error",
                markup=False,
            )
            return
        self.apply_scan_state(state)
        self._set_status(f"Loaded session {state.session_id} ({state.scan_mode} mode).")

    def start_scan(self, mode: str) -> None:
        if self._busy:
            self.notify("Another operation is currently running.", severity="warning")
            return

        self._cancel_event.clear()
        self._set_busy(True, f"Running {mode} scan...")

        def _worker() -> None:
            def _on_progress(stage: str, message: str) -> None:
                if not self._cancel_event.is_set():
                    self._safe_call_from_thread(self._set_status, f"[{stage}] {message}")

            try:
                state = self.controller.run_scan(
                    mode=mode,
                    include_vendor_probes=self.include_vendor_probes,
                    save_session=True,
                    record_telemetry=self.record_telemetry,
                    progress_callback=_on_progress,
                )
            except Exception as exc:
                self._safe_call_from_thread(self._on_scan_error, str(exc))
                return

            if self._cancel_event.is_set():
                self._safe_call_from_thread(self._on_scan_cancelled)
                return

            self._safe_call_from_thread(self._on_scan_complete, state)

        self._worker_thread = threading.Thread(target=_worker, daemon=True)
        self._worker_thread.start()

    def _on_scan_complete(self, state: ScanState) -> None:
        self._set_busy(False)
        self.apply_scan_state(state)
        self.refresh_history_and_recovery()
        sid_note = f" | Session: {state.session_id}" if state.session_id else ""
        self._set_status(f"Scan complete ({state.scan_mode} mode){sid_note}.")

    def _on_scan_cancelled(self) -> None:
        self._set_busy(False, "Scan cancelled.")
        self.notify("Scan cancelled.", severity="warning")

    def _on_scan_error(self, error_msg: str) -> None:
        self._set_busy(False, f"Scan failed: {error_msg}")
        self.notify(f"Scan failed: {error_msg}", severity="error", markup=False)

    def apply_scan_state(self, state: ScanState) -> None:
        """Populate all 6 tabs from a controller-produced ScanState."""
        self.scan_state = state
        self.selected_action_ids.clear()
        self._render_overview()
        self._render_performance()
        self._render_cleanup_table()
        self._render_apps()
        self._render_security()

    # ------------------------------------------------------------------
    # Tab 1: Overview
    # ------------------------------------------------------------------

    def _render_overview(self) -> None:
        state = self.scan_state
        if state is None:
            return

        snap = state.snapshot or {}
        system = snap.get("system") if isinstance(snap.get("system"), dict) else {}
        mem = system.get("memory") if isinstance(system.get("memory"), dict) else {}
        disk = system.get("disk") if isinstance(system.get("disk"), dict) else {}
        uptime = system.get("uptime") if isinstance(system.get("uptime"), dict) else {}
        os_info = system.get("os_info") if isinstance(system.get("os_info"), dict) else {}
        hardware = system.get("hardware") if isinstance(system.get("hardware"), dict) else {}
        cpu_sampling = system.get("cpu_sampling") if isinstance(system.get("cpu_sampling"), dict) else {}

        cpu_pct = cpu_sampling.get("current_percent", system.get("cpu_percent", 0.0))
        if not isinstance(cpu_pct, (int, float)) or isinstance(cpu_pct, bool):
            cpu_pct = 0.0

        mem_used = _extract_bytes(mem, "used_bytes", "used_gb")
        mem_total = _extract_bytes(mem, "total_bytes", "total_gb")
        disk_used = _extract_bytes(disk, "used_bytes", "used_gb")
        disk_free = _extract_bytes(disk, "free_bytes", "free_gb")

        os_label = " ".join(
            str(x).strip()
            for x in (os_info.get("os_name"), os_info.get("os_version"))
            if x
        ) or str(snap.get("platform") or "Unknown OS")
        hw_label = str(hardware.get("cpu_brand") or hardware.get("architecture") or "").strip()

        health_lines = [
            "[bold]System Health & Vitals[/bold]",
            f"  OS / Hardware: {_esc(os_label)}" + (f" ({_esc(hw_label)})" if hw_label else ""),
            f"  CPU Utilization: {float(cpu_pct):.1f}%",
            (
                f"  Memory: {float(mem.get('used_percent') or 0.0):.1f}% "
                f"({_format_bytes(mem_used)} used / {_format_bytes(mem_total)} total)"
                + (
                    f" | Pressure: {_esc(mem.get('pressure_level'))}"
                    if mem.get("pressure_level")
                    else ""
                )
            ),
            (
                f"  Primary Disk: {float(disk.get('used_percent') or 0.0):.1f}% full "
                f"({_format_bytes(disk_used)} used / {_format_bytes(disk_free)} free)"
            ),
            f"  Uptime: {_esc(uptime.get('formatted', 'Unknown'))} | Mode: {_esc(state.scan_mode)}",
        ]
        if state.session_id:
            health_lines.append(f"  Session ID: {_esc(state.session_id)}")
        self.query_one("#overview-health", Static).update("\n".join(health_lines))

        # Top findings summary
        findings_lines = ["[bold]Top Findings Summary[/bold]"]
        findings_lines.append(
            f"  Performance findings: {len(state.performance_findings)} | "
            f"Security findings: {len(state.security_findings)}"
        )
        combined = list(state.performance_findings[:3]) + list(state.security_findings[:2])
        if combined:
            for item in combined:
                sev = str(item.get("severity", "info")).upper()
                tag = _finding_type_tag(item.get("finding_type"))
                title = _truncate(item.get("title", ""), 80)
                findings_lines.append(f"  • [{_esc(sev)}] {_esc(tag)} {_esc(title)}")
        else:
            findings_lines.append("  No critical performance or security findings.")
        self.query_one("#overview-findings", Static).update("\n".join(findings_lines))

        # Storage hygiene summary
        intel_summary = (state.cleanup_report or {}).get("summary") or {}
        actionable_count = intel_summary.get(
            "actionable_count",
            len(self.controller.filter_candidates(state, bucket="high_priority_actionable")),
        )
        review_count = intel_summary.get(
            "review_count",
            len(self.controller.filter_candidates(state, bucket="review")),
        )
        blocked_count = intel_summary.get(
            "blocked_count",
            len(self.controller.filter_candidates(state, bucket="blocked")),
        )
        info_count = intel_summary.get(
            "informational_count",
            len(self.controller.filter_candidates(state, bucket="informational")),
        )
        actionable_bytes = intel_summary.get("actionable_reclaim_bytes", 0)
        staged_bytes = intel_summary.get("staged_for_undo_bytes", 0)
        immediate_bytes = intel_summary.get("immediate_reclaim_bytes", 0)
        review_bytes = intel_summary.get("review_reclaim_bytes", 0)

        storage_lines = [
            "[bold]Storage Hygiene Summary[/bold]",
            f"  Actionable: {actionable_count} item(s) — {_format_bytes(actionable_bytes)} candidate size",
            f"    ├─ Staged for Undo (stays on same volume): {_format_bytes(staged_bytes)}",
            f"    └─ Approx. Immediate Vendor Reclaim:       ~{_format_bytes(immediate_bytes)}",
            f"  Manual Review: {review_count} item(s) ({_format_bytes(review_bytes)}) | "
            f"Blocked: {blocked_count} | Informational: {info_count}",
        ]
        self.query_one("#overview-storage", Static).update("\n".join(storage_lines))

        # Longitudinal trends summary
        trends = state.trends or {}
        trend_lines = ["[bold]Longitudinal Trends[/bold]"]
        if not trends or trends.get("insufficient_data", True):
            snap_count = trends.get("snapshot_count", 0) if isinstance(trends, dict) else 0
            trend_lines.append(
                f"  Insufficient telemetry history for trends (snapshots recorded: {snap_count}; need >= 2)."
            )
        else:
            trend_lines.append(
                f"  Snapshots: {trends.get('snapshot_count', 0)} "
                f"({_esc(trends.get('oldest_recorded_at', '?'))} → {_esc(trends.get('latest_recorded_at', '?'))})"
            )
            disk_delta = trends.get("disk_free_delta_bytes")
            if disk_delta is not None:
                trend_lines.append(f"  Disk Free Delta: {_format_signed_bytes(disk_delta)}")
            avg_cpu = trends.get("avg_cpu_percent")
            avg_mem = trends.get("avg_mem_used_percent")
            if avg_cpu is not None or avg_mem is not None:
                trend_lines.append(
                    f"  Avg CPU: {avg_cpu if avg_cpu is not None else '-'}% | "
                    f"Avg Memory: {avg_mem if avg_mem is not None else '-'}% | "
                    f"Memory Pressure Events: {trends.get('recurring_memory_pressure_count', 0)}"
                )
            growing = trends.get("growing_caches") or []
            if growing:
                top_g = ", ".join(
                    f"{item.get('app_name', '?')} ({_format_signed_bytes(item.get('delta_bytes', 0))})"
                    for item in growing[:3]
                )
                trend_lines.append(f"  Growing Caches: {_esc(top_g)}")
        self.query_one("#overview-trends", Static).update("\n".join(trend_lines))

    # ------------------------------------------------------------------
    # Tab 2: Performance
    # ------------------------------------------------------------------

    def _render_performance(self) -> None:
        state = self.scan_state
        if state is None:
            return

        findings_table = self.query_one("#perf-findings-table", DataTable)
        findings_table.clear()
        for f in state.performance_findings:
            sev = str(f.get("severity", "info")).upper()
            tag = _finding_type_tag(f.get("finding_type"))
            title = _truncate(f.get("title", ""), 48)
            reason = _truncate(f.get("reason", ""), 90)
            findings_table.add_row(_cell(sev), _cell(tag), _cell(title), _cell(reason))

        apps_table = self.query_one("#perf-apps-table", DataTable)
        apps_table.clear()
        inventory = (state.snapshot or {}).get("application_inventory") or []
        running = [a for a in inventory if isinstance(a, dict) and a.get("running")]
        running.sort(
            key=lambda x: (float(x.get("cpu_percent", 0.0) or 0.0), float(x.get("mem_percent", 0.0) or 0.0)),
            reverse=True,
        )
        for app in running[:25]:
            name = _truncate(app.get("name") or "Unknown", 30)
            cpu = f"{float(app.get('cpu_percent', 0.0) or 0.0):.1f}%"
            mem = f"{float(app.get('mem_percent', 0.0) or 0.0):.1f}%"
            procs = str(app.get("process_count", 1))
            total_mb = app.get("total_size_mb")
            if isinstance(total_mb, (int, float)) and not isinstance(total_mb, bool) and total_mb > 0:
                fp_bytes = int(round(total_mb * (1024 ** 2)))
            else:
                fp_bytes = int(round((app.get("app_size_bytes") or 0) + (app.get("data_size_bytes") or 0)))
            apps_table.add_row(
                _cell(name), _cell(cpu), _cell(mem), _cell(procs), _cell(_format_bytes(fp_bytes))
            )

    # ------------------------------------------------------------------
    # Tab 3: Storage Cleanup
    # ------------------------------------------------------------------

    def _update_filter_buttons(self) -> None:
        mapping = {
            None: "cleanup-filter-all",
            "high_priority_actionable": "cleanup-filter-actionable",
            "review": "cleanup-filter-review",
            "blocked": "cleanup-filter-blocked",
            "informational": "cleanup-filter-info",
        }
        for bucket_val, btn_id in mapping.items():
            btn = self.query_one(f"#{btn_id}", Button)
            btn.variant = "primary" if self.active_bucket_filter == bucket_val else "default"

    def _row_select_marker(self, row: CandidateRow) -> str:
        if not row.executable or not row.action_id:
            return "[—]"
        return "[x]" if row.action_id in self.selected_action_ids else "[ ]"

    def _render_cleanup_table(self) -> None:
        self._update_filter_buttons()
        table = self.query_one("#cleanup-table", DataTable)
        table.clear()

        if self.scan_state is None:
            self._filtered_candidates = []
            self._update_selection_summary()
            return

        rows = self.controller.filter_candidates(
            self.scan_state,
            bucket=self.active_bucket_filter,
        )
        self._filtered_candidates = rows

        for idx, row in enumerate(rows):
            marker = self._row_select_marker(row)
            bucket = _BUCKET_LABELS.get(row.bucket, row.bucket)
            source = _truncate(row.source or row.target, 28)
            category = _truncate(row.category, 20)
            size_str = _format_bytes(row.estimated_reclaim_bytes or row.size_bytes)
            conf_str = _format_score(row.confidence)
            risk_str = _format_score(row.risk)
            rev_str = "Yes" if row.reversible else "No"
            action_str = _truncate(row.action_type or row.recommended_action or "-", 18)
            table.add_row(
                _cell(marker),
                _cell(bucket),
                _cell(source),
                _cell(category),
                _cell(size_str),
                _cell(conf_str),
                _cell(risk_str),
                _cell(rev_str),
                _cell(action_str),
                key=f"cand-{idx}",
            )

        self._update_selection_summary()
        if rows:
            self._render_cleanup_detail(rows[0])
        else:
            self.query_one("#cleanup-detail", Static).update("No candidates match the current filter.")

    def _update_selection_summary(self) -> None:
        banner = self.query_one("#selection-summary", Static)
        if self.scan_state is None:
            banner.update(
                "Selected: 0 | Selected candidate size: 0 B (NOT guaranteed recovered disk space) | "
                "Staged for Undo (stays on same volume): 0 B | Approx. Immediate Vendor Reclaim: ~0 B"
            )
            return

        summary = self.controller.summarize_selection(
            self.scan_state,
            sorted(self.selected_action_ids),
        )
        lines = [
            (
                f"[bold]Selected: {summary.selected_count} action(s)[/bold] | "
                f"Selected candidate size: {_format_bytes(summary.selected_candidate_bytes)} "
                "(NOT guaranteed recovered disk space)"
            ),
            (
                f"Staged for Undo (stays on same volume): {_format_bytes(summary.staged_for_undo_bytes)} | "
                f"Approx. Immediate Vendor Reclaim: ~{_format_bytes(summary.immediate_vendor_reclaim_bytes)}"
            ),
        ]
        if summary.irreversible_count > 0:
            lines.append(
                f"[bold red]WARNING: {summary.irreversible_count} irreversible action(s) selected — "
                "cannot be undone![/bold red]"
            )
        banner.update("\n".join(lines))

    def _render_cleanup_detail(self, row: CandidateRow) -> None:
        rev_label = "Reversible" if row.reversible else "[bold red]Irreversible[/bold red]"
        exec_label = "[green]Executable[/green]" if row.executable else "[yellow]Non-Executable[/yellow]"
        lines = [
            f"[bold]{_esc(row.source or row.category)}[/bold] ({_esc(_BUCKET_LABELS.get(row.bucket, row.bucket))}) — {exec_label} | {rev_label}",
            f"  Target: {_esc(row.target)}",
            f"  Action ID: {_esc(row.action_id or 'None')} | Action: {_esc(row.action_type or row.recommended_action or 'None')} | "
            f"Size: {_format_bytes(row.size_bytes)} | Est. Reclaim: {_format_bytes(row.estimated_reclaim_bytes)}",
        ]
        if row.evidence:
            lines.append("  Evidence:")
            for ev in row.evidence[:6]:
                lines.append(f"    • {_esc(ev)}")
        if row.blockers:
            lines.append("  [bold red]Blockers:[/bold red]")
            for blk in row.blockers:
                lines.append(f"    • [red]{_esc(blk)}[/red]")
        self.query_one("#cleanup-detail", Static).update("\n".join(lines))

    def _highlighted_candidate(self) -> Optional[Tuple[int, CandidateRow]]:
        if not self._filtered_candidates:
            return None
        table = self.query_one("#cleanup-table", DataTable)
        row_idx = table.cursor_row
        if row_idx is None or row_idx < 0 or row_idx >= len(self._filtered_candidates):
            return None
        return row_idx, self._filtered_candidates[row_idx]

    def _non_executable_reason(self, row: CandidateRow) -> str:
        if row.blockers:
            return f"Cannot select: {'; '.join(row.blockers)}"
        if row.bucket == "blocked":
            return "Cannot select: candidate is blocked by safety policy."
        if row.bucket == "review":
            return "Cannot select: manual review only (not auto-executable)."
        if row.bucket == "informational":
            return "Cannot select: informational item only (no cleanup action)."
        return "Cannot select: candidate is not executable."

    def toggle_highlighted_candidate(self) -> None:
        item = self._highlighted_candidate()
        if item is None:
            self.notify("No candidate highlighted.", severity="warning")
            return
        row_idx, row = item
        if not row.executable or not row.action_id:
            reason = self._non_executable_reason(row)
            self._set_status(reason)
            self.notify(reason, severity="warning", markup=False)
            self._render_cleanup_detail(row)
            return

        if row.action_id in self.selected_action_ids:
            self.selected_action_ids.remove(row.action_id)
        else:
            self.selected_action_ids.add(row.action_id)

        table = self.query_one("#cleanup-table", DataTable)
        table.update_cell_at((row_idx, 0), _cell(self._row_select_marker(row)))
        self._update_selection_summary()

    def select_safe_reversible(self) -> None:
        """Select ONLY `default_selectable=True` candidates (never irreversible/blocked/review)."""
        if self.scan_state is None:
            self.notify("Run a scan first.", severity="warning")
            return

        self.selected_action_ids.clear()
        for row in self.scan_state.candidates:
            if row.default_selectable and row.action_id:
                self.selected_action_ids.add(row.action_id)

        table = self.query_one("#cleanup-table", DataTable)
        for idx, row in enumerate(self._filtered_candidates):
            table.update_cell_at((idx, 0), _cell(self._row_select_marker(row)))
        self._update_selection_summary()
        self.notify(
            f"Selected {len(self.selected_action_ids)} safe reversible action(s).",
            severity="information",
        )

    def clear_selection(self) -> None:
        self.selected_action_ids.clear()
        table = self.query_one("#cleanup-table", DataTable)
        for idx, row in enumerate(self._filtered_candidates):
            table.update_cell_at((idx, 0), _cell(self._row_select_marker(row)))
        self._update_selection_summary()

    def open_preview_modal(self) -> None:
        if self.scan_state is None:
            self.notify("Run a scan first.", severity="warning")
            return
        if not self.selected_action_ids:
            self.notify("No executable actions selected.", severity="warning")
            return

        ordered_ids = sorted(self.selected_action_ids)
        summary = self.controller.summarize_selection(self.scan_state, ordered_ids)
        previews = self.controller.preview_actions(self.scan_state, ordered_ids)
        self.push_screen(PreviewModal(previews=previews, summary=summary))

    def request_execute_selected(self) -> None:
        if self._busy:
            self.notify("Another operation is currently running.", severity="warning")
            return
        if self.scan_state is None:
            self.notify("Run a scan first.", severity="warning")
            return

        ordered_ids = sorted(self.selected_action_ids)
        summary = self.controller.summarize_selection(self.scan_state, ordered_ids)
        if summary.selected_count == 0:
            self.notify("No executable actions selected.", severity="warning")
            return

        rows_by_aid = {r.action_id: r for r in self.scan_state.candidates if r.action_id}
        selected_rows = [rows_by_aid[aid] for aid in summary.selected_action_ids if aid in rows_by_aid]

        def _on_confirm(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._start_execute_worker(summary.selected_action_ids)

        self.push_screen(ConfirmExecuteModal(summary=summary, rows=selected_rows), _on_confirm)

    def _start_execute_worker(self, action_ids: List[str]) -> None:
        if self.scan_state is None:
            return
        state = self.scan_state
        self._cancel_event.clear()
        self._set_busy(True, f"Executing {len(action_ids)} approved action(s)...")

        def _worker() -> None:
            def _on_progress(current: int, total: int, message: str) -> None:
                self._safe_call_from_thread(self._set_status, f"[{current}/{total}] {message}")

            try:
                outcome = self.controller.execute_approved_actions(
                    state=state,
                    selected_action_ids=action_ids,
                    cancel_event=self._cancel_event,
                    progress_callback=_on_progress,
                    record_telemetry=self.record_telemetry,
                )
            except Exception as exc:
                self._safe_call_from_thread(self._on_execute_error, str(exc))
                return
            self._safe_call_from_thread(self._on_execute_complete, outcome)

        self._worker_thread = threading.Thread(target=_worker, daemon=True)
        self._worker_thread.start()

    def _on_execute_complete(self, outcome: Dict[str, Any]) -> None:
        self._set_busy(False)
        completed = outcome.get("completed_count", 0)
        failed = outcome.get("failed_count", 0)
        skipped = outcome.get("skipped_count", 0)
        recovered = outcome.get("total_actual_recovered_bytes", 0)
        cancelled = outcome.get("cancelled", False)

        self.selected_action_ids.clear()
        self._render_cleanup_table()
        self.refresh_history_and_recovery()

        status_msg = (
            f"Execution {'cancelled' if cancelled else 'complete'}: "
            f"{completed} succeeded, {failed} failed, {skipped} skipped | "
            f"Actual recovered: {_format_bytes(recovered)}"
        )
        self._set_status(status_msg)
        self.notify(
            status_msg,
            severity="warning" if (failed or cancelled) else "information",
            markup=False,
        )

    def _on_execute_error(self, error_msg: str) -> None:
        self._set_busy(False, f"Execution failed: {error_msg}")
        self.notify(f"Execution failed: {error_msg}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Tab 4: Applications
    # ------------------------------------------------------------------

    def _render_apps(self) -> None:
        state = self.scan_state
        if state is None:
            return

        self._app_profiles = list(state.app_profiles or [])
        summary = state.app_summary or {}

        banner = self.query_one("#apps-summary", Static)
        banner.update(
            f"[bold]Applications: {summary.get('total_apps', len(self._app_profiles))}[/bold] | "
            f"Running: {summary.get('running_apps', 0)} | "
            f"Startup: {summary.get('startup_apps', 0)} | "
            f"Total Footprint: {_format_bytes(summary.get('total_footprint_bytes', 0))} | "
            f"Total Cache: {_format_bytes(summary.get('total_cache_bytes', 0))}"
        )

        table = self.query_one("#apps-table", DataTable)
        table.clear()
        for idx, prof in enumerate(self._app_profiles):
            table.add_row(
                _cell(_truncate(prof.name, 28)),
                _cell(_truncate(prof.version or "-", 12)),
                _cell(_format_bytes(prof.total_footprint_bytes)),
                _cell(_format_bytes(prof.cache_size_bytes)),
                _cell(_format_bytes(prof.associated_data_bytes)),
                _cell("Yes" if prof.running else "No"),
                _cell("Yes" if prof.startup_enabled else "No"),
                _cell(_truncate(prof.signature_status or "unknown", 12)),
                key=f"app-{idx}",
            )

        if self._app_profiles:
            self._render_app_detail(self._app_profiles[0])
        else:
            self.query_one("#app-detail", Static).update("No installed applications found.")

    def _render_app_detail(self, prof: ApplicationProfile) -> None:
        lines = [
            f"[bold]{_esc(prof.name)}[/bold] (v{_esc(prof.version or '?')}) | "
            f"Bundle: {_esc(prof.bundle_id or '-')} | Signature: {_esc(prof.signature_status or 'unknown')}",
            f"  Install: {_esc(prof.install_location or '-')}",
            (
                f"  Runtime: {'Running' if prof.running else 'Not running'} | "
                f"PIDs: {_esc(', '.join(str(p) for p in prof.pids) if prof.pids else '-')} | "
                f"CPU: {prof.cpu_percent:.1f}% | RAM: {prof.memory_percent:.1f}%"
            ),
        ]

        if prof.associated_paths:
            lines.append("  Associated Paths:")
            for entry in prof.associated_paths[:10]:
                tag = "[disposable]" if entry.get("disposable") else "[persistent]"
                size_str = _format_bytes(entry.get("size_bytes"))
                lines.append(
                    f"    • {_esc(tag)} ({_esc(entry.get('role', 'other'))}, {size_str}) "
                    f"{_esc(entry.get('path', ''))}"
                )
        else:
            lines.append("  Associated Paths: (none tracked)")

        if prof.startup_entries or prof.background_services:
            lines.append(
                f"  Startup / Services: {len(prof.startup_entries)} startup entry(ies), "
                f"{len(prof.background_services)} background service(s)"
            )
            for se in (prof.startup_entries + prof.background_services)[:5]:
                label = se.get("label") or se.get("name") or "unknown"
                lines.append(f"    • {_esc(label)}")

        if prof.uninstall_hint:
            lines.append(f"  Uninstall Guidance (informational only): {_esc(prof.uninstall_hint)}")

        self.query_one("#app-detail", Static).update("\n".join(lines))

    # ------------------------------------------------------------------
    # Tab 5: Security
    # ------------------------------------------------------------------

    def _render_security(self) -> None:
        state = self.scan_state
        if state is None:
            return

        snap = state.snapshot or {}
        system = snap.get("system") if isinstance(snap.get("system"), dict) else {}
        posture = system.get("security_posture") if isinstance(system.get("security_posture"), dict) else {}

        posture_parts: List[str] = []
        for key, label in _SECURITY_POSTURE_LABELS:
            val = posture.get(key)
            if val is not None:
                val_str = "enabled" if val is True else ("disabled" if val is False else str(val))
                posture_parts.append(f"{label}: {_esc(val_str)}")

        posture_text = "[bold]OS Security Posture[/bold]\n  " + (
            " | ".join(posture_parts) if posture_parts else "No OS security posture signals available."
        )
        self.query_one("#security-posture", Static).update(posture_text)

        sec_table = self.query_one("#security-table", DataTable)
        sec_table.clear()
        for f in state.security_findings:
            sev = str(f.get("severity", "info")).upper()
            tag = _finding_type_tag(f.get("finding_type"))
            title = _truncate(f.get("title", ""), 48)
            detail = _truncate(f.get("reason", ""), 90)
            sec_table.add_row(_cell(sev), _cell(tag), _cell(title), _cell(detail))

        startup_table = self.query_one("#startup-table", DataTable)
        startup_table.clear()
        startup_entries = snap.get("startup_entries") or []
        for entry in startup_entries:
            if not isinstance(entry, dict):
                continue
            label = _truncate(entry.get("label") or entry.get("name") or "Unknown", 36)
            stype = _truncate(entry.get("type") or "-", 16)
            running = "Yes" if entry.get("is_running") else "No"
            dev = _truncate(entry.get("developer") or entry.get("status") or "Unknown", 28)
            startup_table.add_row(_cell(label), _cell(stype), _cell(running), _cell(dev))

    # ------------------------------------------------------------------
    # Tab 6: History & Recovery
    # ------------------------------------------------------------------

    def refresh_history_and_recovery(self) -> None:
        data = self.controller.get_history_and_recovery(limit=50)
        self._history_records = list(data.get("history") or [])
        self._recovery_data = data.get("recovery") or {}

        totals = self._recovery_data.get("totals") if isinstance(self._recovery_data, dict) else {}
        if not isinstance(totals, dict):
            totals = {}

        recoverable_count = totals.get("recoverable_count", 0)
        undo_ready_count = totals.get("undo_ready_count", 0)
        total_retained = totals.get("total_retained_bytes", 0)
        tracked_retained = totals.get("retained_tracked_bytes", 0)
        untracked_retained = totals.get("retained_untracked_bytes", 0)

        self.query_one("#recovery-summary", Static).update(
            f"[bold]Recovery Storage Retained for Undo: {_format_bytes(total_retained)}[/bold] "
            f"(Tracked: {_format_bytes(tracked_retained)}, Untracked: {_format_bytes(untracked_retained)}) | "
            f"Recoverable items: {recoverable_count} ({undo_ready_count} ready to undo)"
        )

        table = self.query_one("#history-table", DataTable)
        table.clear()
        for idx, rec in enumerate(self._history_records):
            ts = _truncate(rec.get("timestamp") or "-", 19)
            aid = _truncate(rec.get("action_id") or rec.get("id") or "-", 24)
            atype = _truncate(rec.get("action_type") or "-", 18)
            status = _truncate(rec.get("status") or ("undone" if rec.get("undone") else "executed"), 14)
            rev = "Yes" if rec.get("reversible") else "No"
            recovered = _format_bytes(rec.get("actual_recovered_bytes", 0))
            target = _truncate(rec.get("target") or rec.get("original_path") or "-", 44)
            table.add_row(
                _cell(ts),
                _cell(aid),
                _cell(atype),
                _cell(status),
                _cell(rev),
                _cell(recovered),
                _cell(target),
                key=f"hist-{idx}",
            )

    def _request_undo_selected(self) -> None:
        if self._busy:
            self.notify("Another operation is currently running.", severity="warning")
            return
        if not self._history_records:
            self.notify("No history records available.", severity="warning")
            return

        table = self.query_one("#history-table", DataTable)
        row_idx = table.cursor_row
        if row_idx is None or row_idx < 0 or row_idx >= len(self._history_records):
            self.notify("No history record highlighted.", severity="warning")
            return

        rec = self._history_records[row_idx]
        target_id = rec.get("id") or rec.get("action_id")
        if not target_id:
            self.notify("Highlighted record has no Action ID.", severity="warning")
            return
        if not rec.get("reversible"):
            self.notify("Selected action is irreversible and cannot be undone.", severity="warning")
            return

        details = [
            f"[bold]Restore Action: {_esc(target_id)}[/bold]",
            f"  Type: {_esc(rec.get('action_type', '-'))}",
            f"  Target: {_esc(rec.get('target') or rec.get('original_path') or '-')}",
            f"  Status: {_esc(rec.get('status', '-'))}",
            "",
            "Restore validates backup integrity live and never overwrites existing files.",
        ]

        def _on_confirm(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._start_undo_worker(action_id=str(target_id))

        self.push_screen(ConfirmUndoModal("Confirm Undo Selected Action", details), _on_confirm)

    def _request_undo_last(self) -> None:
        if self._busy:
            self.notify("Another operation is currently running.", severity="warning")
            return

        details = [
            "[bold]Restore Most Recent Reversible Action[/bold]",
            "This will delegate directly to MaintenanceController.undo_last_action().",
            "Restore validates backup integrity live and never overwrites existing files.",
        ]

        def _on_confirm(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._start_undo_worker(action_id=None)

        self.push_screen(ConfirmUndoModal("Confirm Undo Last Action", details), _on_confirm)

    def _start_undo_worker(self, action_id: Optional[str]) -> None:
        self._set_busy(True, "Restoring action...")

        def _worker() -> None:
            try:
                if action_id is None:
                    result = self.controller.undo_last_action()
                else:
                    result = self.controller.undo_action_by_id(action_id)
            except Exception as exc:
                self._safe_call_from_thread(self._on_undo_error, str(exc))
                return
            self._safe_call_from_thread(self._on_undo_complete, result)

        self._worker_thread = threading.Thread(target=_worker, daemon=True)
        self._worker_thread.start()

    def _on_undo_complete(self, result: Dict[str, Any]) -> None:
        self._set_busy(False)
        self.refresh_history_and_recovery()
        success = bool(result.get("success"))
        msg = result.get("message") or result.get("error") or ("Undo succeeded." if success else "Undo failed.")
        self._set_status(str(msg))
        self.notify(str(msg), severity="information" if success else "error", markup=False)

    def _on_undo_error(self, error_msg: str) -> None:
        self._set_busy(False, f"Undo failed: {error_msg}")
        self.notify(f"Undo failed: {error_msg}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Key actions & Widget events
    # ------------------------------------------------------------------

    def action_quick_scan(self) -> None:
        self.start_scan("quick")

    def action_deep_scan(self) -> None:
        self.start_scan("deep")

    def action_toggle_selection(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        if tabs.active == "tab-cleanup":
            self.toggle_highlighted_candidate()

    def action_preview_selected(self) -> None:
        self.open_preview_modal()

    def action_switch_tab(self, tab_id: str) -> None:
        self.query_one("#main-tabs", TabbedContent).active = tab_id

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "cleanup-table":
            idx = event.cursor_row
            if 0 <= idx < len(self._filtered_candidates):
                self._render_cleanup_detail(self._filtered_candidates[idx])
        elif event.data_table.id == "apps-table":
            idx = event.cursor_row
            if 0 <= idx < len(self._app_profiles):
                self._render_app_detail(self._app_profiles[idx])

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-quick-scan":
            self.start_scan("quick")
        elif bid == "btn-deep-scan":
            self.start_scan("deep")
        elif bid == "btn-cancel":
            if self._busy:
                self._cancel_event.set()
                self._set_status("Cancelling...")
        elif bid == "cleanup-filter-all":
            self.active_bucket_filter = None
            self._render_cleanup_table()
        elif bid == "cleanup-filter-actionable":
            self.active_bucket_filter = "high_priority_actionable"
            self._render_cleanup_table()
        elif bid == "cleanup-filter-review":
            self.active_bucket_filter = "review"
            self._render_cleanup_table()
        elif bid == "cleanup-filter-blocked":
            self.active_bucket_filter = "blocked"
            self._render_cleanup_table()
        elif bid == "cleanup-filter-info":
            self.active_bucket_filter = "informational"
            self._render_cleanup_table()
        elif bid == "btn-toggle-select":
            self.toggle_highlighted_candidate()
        elif bid == "btn-select-safe":
            self.select_safe_reversible()
        elif bid == "btn-clear-select":
            self.clear_selection()
        elif bid == "btn-preview":
            self.open_preview_modal()
        elif bid == "btn-execute":
            self.request_execute_selected()
        elif bid == "btn-refresh-history":
            self.refresh_history_and_recovery()
        elif bid == "btn-undo-selected":
            self._request_undo_selected()
        elif bid == "btn-undo-last":
            self._request_undo_last()


def launch_tui(
    *,
    controller: Optional[MaintenanceController] = None,
    initial_session_id: Optional[str] = None,
    initial_mode: str = "quick",
    include_vendor_probes: bool = True,
    record_telemetry: bool = True,
    auto_scan: bool = False,
) -> None:
    """Launch the interactive Textual TUI application."""
    app = MaintenanceApp(
        controller=controller,
        initial_session_id=initial_session_id,
        initial_mode=initial_mode,
        include_vendor_probes=include_vendor_probes,
        record_telemetry=record_telemetry,
        auto_scan=auto_scan,
    )
    app.run()
