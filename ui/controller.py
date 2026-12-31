"""
ui/controller.py

Framework-agnostic maintenance controller and state dataclasses shared by
both TUI and future Desktop GUI frontends.

Safety invariants:
- ZERO UI framework imports (pure Python stdlib + existing backend packages).
- ZERO duplicated safety/validation/undo logic: delegates directly to
  Actions/, Analysis/, and models/.
- Read-only methods (`run_scan`, `load_session`, `filter_candidates`,
  `summarize_selection`, `preview_actions`, `get_history_and_recovery`)
  never mutate user files or run cleanup commands.
- Blocked and review-only candidates can NEVER become executable.
- Irreversible actions NEVER have `default_selectable=True`.
- Real execution strictly runs only executable planned actions with live
  running-process validation enabled (`live_process_check=True`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import inspect
import os
import threading
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from Actions.executor import execute_action
from Actions.history import load_history
from Actions.models import ProposedAction
from Actions.planner import plan_actions
from Actions.recovery import collect_recovery_summary
from Actions.undo import undo_action as _undo_action
from Actions.undo import undo_last_action as _undo_last_action
from Actions.validator import validate_action
from Analysis.app_manager import (
    ApplicationProfile,
    build_app_profiles,
    summarize_applications,
)
from Analysis.cleanup import (
    REVERSIBLE_STAGED_ACTIONS,
    analyze_cleanup,
    analyze_cleanup_intelligence,
)
from Analysis.performance import analyze_performance
from Analysis.policy import DEFAULT_POLICY, PolicyConfig
from Analysis.security import analyze_security
from models.recommendation import sort_recommendations
from models.scan_session import (
    create_scan_session,
    is_session_expired,
    load_scan_session,
    record_session_execution,
    save_scan_session,
)
from models.snapshot import build_snapshot
from models.telemetry_store import (
    compute_trends,
    record_maintenance_event,
    record_snapshot,
)

VALID_CANDIDATE_BUCKETS = frozenset({
    "high_priority_actionable",
    "review",
    "informational",
    "blocked",
})

_REPORT_BUCKET_MAP: Tuple[Tuple[str, str], ...] = (
    ("actionable", "high_priority_actionable"),
    ("review", "review"),
    ("informational", "informational"),
    ("blocked", "blocked"),
)


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _non_neg_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    ival = int(round(value))
    return ival if ival >= 0 else default


def _optional_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _call_with_supported_kwargs(func: Callable[..., Any], **candidate_kwargs: Any) -> Any:
    """Invoke `func` passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(func)
    except (ValueError, TypeError):
        return func()

    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return func(**candidate_kwargs)

    accepted = {
        name: value
        for name, value in candidate_kwargs.items()
        if (param := sig.parameters.get(name)) is not None
        and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return func(**accepted)


@dataclass
class CandidateRow:
    """Framework-agnostic view row representing a single cleanup candidate."""

    candidate_id: str
    action_id: Optional[str]
    bucket: str
    category: str
    source: Optional[str]
    target: str
    size_bytes: int
    estimated_reclaim_bytes: int
    confidence: Optional[float]
    risk: Optional[float]
    reversible: bool
    action_type: Optional[str]
    recommended_action: Optional[str]
    native_cleanup_id: Optional[str]
    evidence: List[str] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)
    executable: bool = False
    default_selectable: bool = False

    def __post_init__(self) -> None:
        if self.bucket not in VALID_CANDIDATE_BUCKETS:
            raise ValueError(
                f"Invalid bucket {self.bucket!r}; expected one of {sorted(VALID_CANDIDATE_BUCKETS)}"
            )
        self.evidence = [str(item) for item in (self.evidence or [])]
        self.blockers = [str(item) for item in (self.blockers or [])]
        self.size_bytes = _non_neg_int(self.size_bytes)
        self.estimated_reclaim_bytes = _non_neg_int(self.estimated_reclaim_bytes)
        self.reversible = bool(self.reversible)

        # Enforce safety invariants unconditionally.
        can_execute = (
            self.bucket == "high_priority_actionable"
            and isinstance(self.action_id, str)
            and bool(self.action_id.strip())
            and not self.blockers
        )
        self.executable = bool(self.executable and can_execute)
        self.default_selectable = bool(
            self.default_selectable
            and self.executable
            and self.reversible
            and self.action_type != "native_cleanup"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "action_id": self.action_id,
            "bucket": self.bucket,
            "category": self.category,
            "source": self.source,
            "target": self.target,
            "size_bytes": self.size_bytes,
            "estimated_reclaim_bytes": self.estimated_reclaim_bytes,
            "confidence": self.confidence,
            "risk": self.risk,
            "reversible": self.reversible,
            "action_type": self.action_type,
            "recommended_action": self.recommended_action,
            "native_cleanup_id": self.native_cleanup_id,
            "evidence": list(self.evidence),
            "blockers": list(self.blockers),
            "executable": self.executable,
            "default_selectable": self.default_selectable,
        }


@dataclass
class SelectionSummary:
    """Aggregated summary of a user's candidate/action selection."""

    selected_count: int
    selected_action_ids: List[str] = field(default_factory=list)
    rejected_ids: List[str] = field(default_factory=list)
    selected_candidate_bytes: int = 0
    staged_for_undo_bytes: int = 0
    immediate_vendor_reclaim_bytes: int = 0
    irreversible_count: int = 0
    irreversible_action_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "selected_count": self.selected_count,
            "selected_action_ids": list(self.selected_action_ids),
            "rejected_ids": list(self.rejected_ids),
            "selected_candidate_bytes": self.selected_candidate_bytes,
            "staged_for_undo_bytes": self.staged_for_undo_bytes,
            "immediate_vendor_reclaim_bytes": self.immediate_vendor_reclaim_bytes,
            "irreversible_count": self.irreversible_count,
            "irreversible_action_ids": list(self.irreversible_action_ids),
        }


@dataclass
class ScanState:
    """Complete read-only state produced by a scan or loaded from a saved session."""

    session_id: Optional[str]
    scan_mode: str
    snapshot: Dict[str, Any]
    performance_findings: List[Dict[str, Any]]
    security_findings: List[Dict[str, Any]]
    cleanup_report: Dict[str, Any]
    proposed_actions: List[ProposedAction]
    candidates: List[CandidateRow]
    app_profiles: List[ApplicationProfile]
    app_summary: Dict[str, Any]
    trends: Dict[str, Any]


def _build_candidate_rows(
    cleanup_report: Dict[str, Any],
    proposed_actions: Sequence[ProposedAction],
    *,
    session_blocker: Optional[str] = None,
) -> List[CandidateRow]:
    """Map cleanup report buckets and planned ProposedActions to CandidateRow entries."""
    actions_by_source_id: Dict[str, ProposedAction] = {
        act.source_recommendation_id: act for act in proposed_actions
    }
    matched_action_ids: Set[str] = set()
    rows: List[CandidateRow] = []

    for report_key, bucket in _REPORT_BUCKET_MAP:
        for cand in cleanup_report.get(report_key) or []:
            cand_id = str(_get_field(cand, "id", "") or "")
            if not cand_id:
                continue

            # Only high_priority_actionable items may bind to a planned executable action.
            planned: Optional[ProposedAction] = (
                actions_by_source_id.get(cand_id)
                if bucket == "high_priority_actionable"
                else None
            )
            if planned is not None:
                matched_action_ids.add(planned.id)

            action_id = planned.id if planned is not None else None
            action_type = (
                planned.action_type
                if planned is not None
                else _get_field(cand, "recommended_action")
            )
            reversible = (
                bool(planned.reversible)
                if planned is not None
                else bool(_get_field(cand, "reversible", False))
            )

            blockers = [str(b) for b in (_get_field(cand, "blockers", []) or [])]
            if session_blocker and bucket == "high_priority_actionable":
                blockers.append(session_blocker)

            executable = (
                bucket == "high_priority_actionable"
                and action_id is not None
                and not blockers
            )
            default_selectable = (
                executable
                and reversible
                and action_type != "native_cleanup"
            )

            rows.append(
                CandidateRow(
                    candidate_id=cand_id,
                    action_id=action_id,
                    bucket=bucket,
                    category=str(_get_field(cand, "category", "unknown") or "unknown"),
                    source=_get_field(cand, "source"),
                    target=str(_get_field(cand, "target", "") or ""),
                    size_bytes=_non_neg_int(_get_field(cand, "size_bytes", 0)),
                    estimated_reclaim_bytes=_non_neg_int(
                        _get_field(cand, "estimated_reclaim_bytes", 0)
                    ),
                    confidence=_optional_float(_get_field(cand, "confidence")),
                    risk=_optional_float(_get_field(cand, "risk")),
                    reversible=reversible,
                    action_type=action_type,
                    recommended_action=_get_field(cand, "recommended_action"),
                    native_cleanup_id=_get_field(cand, "native_cleanup_id"),
                    evidence=[str(e) for e in (_get_field(cand, "evidence", []) or [])],
                    blockers=blockers,
                    executable=executable,
                    default_selectable=default_selectable,
                )
            )

    # Preserve any session-bound planned actions that were not reconstructed
    # from snapshot-only analysis (e.g. vendor-probe actions in a loaded session).
    for act in proposed_actions:
        if act.id in matched_action_ids:
            continue
        meta = act.metadata if isinstance(act.metadata, dict) else {}
        blockers = [session_blocker] if session_blocker else []
        executable = not blockers
        default_selectable = (
            executable
            and bool(act.reversible)
            and act.action_type != "native_cleanup"
        )
        est_bytes = _non_neg_int(meta.get("estimated_reclaim_bytes", 0))
        size_bytes = _non_neg_int(meta.get("size_bytes", est_bytes))
        raw_evidence = meta.get("evidence")
        evidence = (
            [str(e) for e in raw_evidence]
            if isinstance(raw_evidence, list)
            else ([act.description] if act.description else [])
        )
        rows.append(
            CandidateRow(
                candidate_id=act.source_recommendation_id,
                action_id=act.id,
                bucket="high_priority_actionable",
                category=str(meta.get("category") or "unknown"),
                source=meta.get("source"),
                target=act.target,
                size_bytes=size_bytes,
                estimated_reclaim_bytes=est_bytes,
                confidence=_optional_float(meta.get("confidence")),
                risk=_optional_float(meta.get("risk_score")),
                reversible=bool(act.reversible),
                action_type=act.action_type,
                recommended_action=act.action_type,
                native_cleanup_id=meta.get("native_cleanup_id"),
                evidence=evidence,
                blockers=blockers,
                executable=executable,
                default_selectable=default_selectable,
            )
        )

    return rows


def _collect_all_report_candidates(cleanup_report: Dict[str, Any]) -> List[Any]:
    combined: List[Any] = []
    for report_key, _ in _REPORT_BUCKET_MAP:
        combined.extend(cleanup_report.get(report_key) or [])
    return combined


class MaintenanceController:
    """
    Framework-agnostic controller orchestrating scans, session loading,
    candidate filtering, selection accounting, dry-run previews, approved
    execution, history/recovery inspection, and undo.
    """

    def __init__(
        self,
        home_dir: Optional[str] = None,
        *,
        policy: PolicyConfig = DEFAULT_POLICY,
        process_collector: Optional[Callable[[], List[Dict[str, Any]]]] = None,
    ) -> None:
        self.home_dir = os.path.normpath(os.path.expanduser(home_dir)) if home_dir is not None else None
        self.policy = policy
        self._process_collector = process_collector

    def _get_telemetry_db_path(self) -> Optional[str]:
        if self.home_dir is None:
            return None
        return os.path.join(self.home_dir, ".file_cleanup", "telemetry.db")

    def _notify(
        self,
        progress_callback: Optional[Callable[[str, str], None]],
        stage: str,
        message: str,
    ) -> None:
        if progress_callback is not None:
            progress_callback(stage, message)

    def _get_trends_safe(self) -> Dict[str, Any]:
        try:
            return compute_trends(db_path=self._get_telemetry_db_path())
        except Exception:
            return {}

    def _record_telemetry_snapshot_safe(
        self,
        snapshot: Dict[str, Any],
        cleanup_report: Dict[str, Any],
        performance_findings: List[Dict[str, Any]],
        app_profiles: List[ApplicationProfile],
        scan_mode: str,
    ) -> None:
        try:
            profile_dicts: List[Dict[str, Any]] = []
            for prof in app_profiles:
                entry = prof.to_dict()
                entry["cache_bytes"] = prof.cache_size_bytes
                profile_dicts.append(entry)
            record_snapshot(
                snapshot=snapshot,
                cleanup_report=cleanup_report,
                perf_findings=performance_findings,
                app_profiles=profile_dicts,
                scan_mode=scan_mode,
                db_path=self._get_telemetry_db_path(),
            )
        except Exception:
            pass

    def _record_telemetry_maintenance_safe(
        self,
        action: ProposedAction,
        result: Any,
        session_id: Optional[str],
    ) -> None:
        try:
            meta = action.metadata if isinstance(action.metadata, dict) else {}
            target_category = meta.get("category")
            raw_est = _non_neg_int(meta.get("estimated_reclaim_bytes", 0))
            estimated_reclaim_bytes = raw_est if raw_est > 0 else None
            record_maintenance_event(
                result,
                session_id=session_id,
                target_category=target_category,
                estimated_reclaim_bytes=estimated_reclaim_bytes,
                db_path=self._get_telemetry_db_path(),
            )
        except Exception:
            pass

    def run_scan(
        self,
        mode: str = "quick",
        workers: int = 4,
        include_vendor_probes: bool = True,
        save_session: bool = True,
        record_telemetry: bool = True,
        progress_callback: Optional[Callable[[str, str], None]] = None,
    ) -> ScanState:
        """
        Execute a strictly read-only system scan and cleanup intelligence analysis.
        Never mutates user files or executes cleanup commands.
        """
        if mode not in ("quick", "deep"):
            raise ValueError(f"Invalid scan mode: {mode!r}. Expected 'quick' or 'deep'.")
        if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
            raise ValueError("workers must be an integer >= 1")

        self._notify(progress_callback, "snapshot", f"Collecting system snapshot ({mode} scan)...")

        def _on_snapshot_stage(stage_label: str) -> None:
            self._notify(progress_callback, "snapshot", stage_label)

        snapshot = _call_with_supported_kwargs(
            build_snapshot,
            mode=mode,
            max_workers=workers,
            home_dir=self.home_dir,
            progress_callback=_on_snapshot_stage if progress_callback is not None else None,
        )

        self._notify(progress_callback, "analyzers", "Running performance and security analyzers...")
        performance_findings = analyze_performance(snapshot)
        cleanup_findings = analyze_cleanup(snapshot)
        security_findings = analyze_security(snapshot)
        all_recommendations = sort_recommendations(
            list(performance_findings) + list(cleanup_findings) + list(security_findings)
        )

        self._notify(progress_callback, "cleanup", "Running cleanup intelligence pipeline...")
        cleanup_report = analyze_cleanup_intelligence(
            snapshot,
            home_dir=self.home_dir,
            policy=self.policy,
            include_vendor_probes=include_vendor_probes,
            max_workers=workers,
            mode=mode,
        )

        self._notify(progress_callback, "planning", "Planning safe cleanup actions...")
        proposed_actions = plan_actions(
            cleanup_report.get("actionable") or [],
            disk_context=cleanup_report.get("disk_context"),
            policy=self.policy,
        )

        self._notify(progress_callback, "apps", "Building application profiles...")
        all_candidates = _collect_all_report_candidates(cleanup_report)
        app_profiles = build_app_profiles(snapshot, candidates=all_candidates)
        app_summary = summarize_applications(app_profiles)

        session_id: Optional[str] = None
        if save_session:
            self._notify(progress_callback, "session", "Saving scan session...")
            try:
                session = create_scan_session(
                    snapshot=snapshot,
                    recommendations=all_recommendations,
                    proposed_actions=proposed_actions,
                    scan_mode=mode,
                )
                save_scan_session(session, home_dir=self.home_dir)
                session_id = session.session_id
                proposed_actions = [
                    ProposedAction.from_dict(item) for item in session.proposed_actions
                ]
            except Exception:
                session_id = None

        candidates = _build_candidate_rows(cleanup_report, proposed_actions)

        if record_telemetry:
            self._notify(progress_callback, "telemetry", "Recording local telemetry snapshot...")
            self._record_telemetry_snapshot_safe(
                snapshot=snapshot,
                cleanup_report=cleanup_report,
                performance_findings=performance_findings,
                app_profiles=app_profiles,
                scan_mode=mode,
            )

        trends = self._get_trends_safe()
        self._notify(progress_callback, "done", "Scan complete.")

        return ScanState(
            session_id=session_id,
            scan_mode=mode,
            snapshot=snapshot,
            performance_findings=performance_findings,
            security_findings=security_findings,
            cleanup_report=cleanup_report,
            proposed_actions=proposed_actions,
            candidates=candidates,
            app_profiles=app_profiles,
            app_summary=app_summary,
            trends=trends,
        )

    def load_session(self, session_id: str) -> ScanState:
        """
        Load a persisted ScanSession and reconstruct ScanState strictly read-only
        without running a new system scan.
        """
        session = load_scan_session(session_id, home_dir=self.home_dir)
        snapshot = session.snapshot
        scan_mode = session.scan_mode
        proposed_actions = [
            ProposedAction.from_dict(item) for item in session.proposed_actions
        ]

        performance_findings = analyze_performance(snapshot)
        security_findings = analyze_security(snapshot)
        cleanup_report = analyze_cleanup_intelligence(
            snapshot,
            home_dir=self.home_dir,
            policy=self.policy,
            include_vendor_probes=False,
            include_local_inspections=False,
            mode=scan_mode if scan_mode in ("quick", "deep") else "deep",
        )

        session_blocker: Optional[str] = None
        if session.status != "active" or is_session_expired(session):
            session_blocker = (
                f"Scan session '{session.session_id}' is {session.status}; "
                "run a fresh scan before executing actions."
            )

        candidates = _build_candidate_rows(
            cleanup_report,
            proposed_actions,
            session_blocker=session_blocker,
        )
        all_candidates = _collect_all_report_candidates(cleanup_report)
        app_profiles = build_app_profiles(snapshot, candidates=all_candidates)
        app_summary = summarize_applications(app_profiles)
        trends = self._get_trends_safe()

        return ScanState(
            session_id=session.session_id,
            scan_mode=scan_mode,
            snapshot=snapshot,
            performance_findings=performance_findings,
            security_findings=security_findings,
            cleanup_report=cleanup_report,
            proposed_actions=proposed_actions,
            candidates=candidates,
            app_profiles=app_profiles,
            app_summary=app_summary,
            trends=trends,
        )

    def filter_candidates(
        self,
        state: ScanState,
        bucket: Optional[str] = None,
        category: Optional[str] = None,
        executable_only: bool = False,
    ) -> List[CandidateRow]:
        """Filter candidate rows without mutating state."""
        result: List[CandidateRow] = []
        for row in state.candidates:
            if bucket is not None and row.bucket != bucket:
                continue
            if category is not None and row.category != category:
                continue
            if executable_only and not row.executable:
                continue
            result.append(row)
        return result

    def summarize_selection(
        self,
        state: ScanState,
        selected_ids: Iterable[str],
    ) -> SelectionSummary:
        """
        Compute selection accounting while strictly rejecting any non-executable,
        blocked, review-only, informational, or unknown IDs.
        """
        actions_by_id: Dict[str, ProposedAction] = {
            act.id: act for act in state.proposed_actions
        }
        rows_by_action_id: Dict[str, CandidateRow] = {
            row.action_id: row for row in state.candidates if row.action_id
        }
        rows_by_candidate_id: Dict[str, CandidateRow] = {
            row.candidate_id: row for row in state.candidates
        }

        selected_action_ids: List[str] = []
        seen_action_ids: Set[str] = set()
        rejected_ids: List[str] = []
        seen_rejected: Set[str] = set()

        selected_candidate_bytes = 0
        staged_for_undo_bytes = 0
        immediate_vendor_reclaim_bytes = 0
        irreversible_action_ids: List[str] = []

        for raw_id in selected_ids:
            if not isinstance(raw_id, str) or not raw_id.strip():
                key = str(raw_id)
                if key not in seen_rejected:
                    seen_rejected.add(key)
                    rejected_ids.append(key)
                continue

            sid = raw_id.strip()
            row = rows_by_action_id.get(sid) or rows_by_candidate_id.get(sid)
            if (
                row is None
                or not row.executable
                or row.bucket != "high_priority_actionable"
                or not row.action_id
                or bool(row.blockers)
                or row.action_id not in actions_by_id
            ):
                if sid not in seen_rejected:
                    seen_rejected.add(sid)
                    rejected_ids.append(sid)
                continue

            aid = row.action_id
            if aid in seen_action_ids:
                continue
            seen_action_ids.add(aid)
            selected_action_ids.append(aid)

            planned = actions_by_id[aid]
            bytes_val = _non_neg_int(row.estimated_reclaim_bytes)
            selected_candidate_bytes += bytes_val

            if planned.action_type == "native_cleanup":
                immediate_vendor_reclaim_bytes += bytes_val
            elif planned.reversible or planned.action_type in REVERSIBLE_STAGED_ACTIONS:
                staged_for_undo_bytes += bytes_val

            if (not planned.reversible) or (not row.reversible) or planned.action_type == "native_cleanup":
                irreversible_action_ids.append(aid)

        return SelectionSummary(
            selected_count=len(selected_action_ids),
            selected_action_ids=selected_action_ids,
            rejected_ids=rejected_ids,
            selected_candidate_bytes=selected_candidate_bytes,
            staged_for_undo_bytes=staged_for_undo_bytes,
            immediate_vendor_reclaim_bytes=immediate_vendor_reclaim_bytes,
            irreversible_count=len(irreversible_action_ids),
            irreversible_action_ids=irreversible_action_ids,
        )

    def preview_actions(
        self,
        state: ScanState,
        selected_action_ids: Iterable[str],
    ) -> List[Dict[str, Any]]:
        """
        Re-validate and dry-run each valid executable selected action without
        mutating the filesystem.
        """
        selection = self.summarize_selection(state, selected_action_ids)
        actions_by_id = {act.id: act for act in state.proposed_actions}
        rows_by_action_id = {
            row.action_id: row for row in state.candidates if row.action_id
        }

        previews: List[Dict[str, Any]] = []
        for aid in selection.selected_action_ids:
            action = actions_by_id.get(aid)
            row = rows_by_action_id.get(aid)
            if action is None or row is None:
                continue

            validation = validate_action(
                action,
                snapshot=state.snapshot,
                home_dir=self.home_dir,
                live_process_check=True,
                process_collector=self._process_collector,
            )
            dry_result = execute_action(
                action,
                dry_run=True,
                snapshot=state.snapshot,
                home_dir=self.home_dir,
                live_process_check=True,
                process_collector=self._process_collector,
            )
            previews.append({
                "action_id": action.id,
                "action_type": action.action_type,
                "target": action.target,
                "valid": bool(validation.valid and dry_result.success),
                "reason": validation.reason or dry_result.error,
                "dry_run_message": dry_result.message,
                "reversible": bool(action.reversible),
                "estimated_reclaim_bytes": row.estimated_reclaim_bytes,
            })

        return previews

    def execute_approved_actions(
        self,
        state: ScanState,
        selected_action_ids: Iterable[str],
        cancel_event: Optional[threading.Event] = None,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
        record_telemetry: bool = True,
    ) -> Dict[str, Any]:
        """
        Execute strictly approved, executable planned actions with live
        running-process validation (`live_process_check=True`) and cooperative
        cancellation between actions.
        """
        selection = self.summarize_selection(state, selected_action_ids)
        actions_by_id = {act.id: act for act in state.proposed_actions}

        cancelled = False
        completed_count = 0
        failed_count = 0
        skipped_count = len(selection.rejected_ids)
        total_actual_recovered_bytes = 0
        results: List[Dict[str, Any]] = []

        valid_ids = selection.selected_action_ids
        total = len(valid_ids)

        for idx, aid in enumerate(valid_ids):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                skipped_count += total - idx
                break

            action = actions_by_id.get(aid)
            if action is None:
                skipped_count += 1
                continue

            if progress_callback is not None:
                progress_callback(
                    idx + 1,
                    total,
                    f"Executing {action.action_type} on {action.target}",
                )

            result = execute_action(
                action,
                dry_run=False,
                snapshot=state.snapshot,
                home_dir=self.home_dir,
                live_process_check=True,
                process_collector=self._process_collector,
            )
            result_dict = result.to_dict()
            results.append(result_dict)

            if result.success:
                completed_count += 1
                if (
                    isinstance(result.actual_recovered_bytes, int)
                    and not isinstance(result.actual_recovered_bytes, bool)
                    and result.actual_recovered_bytes > 0
                ):
                    total_actual_recovered_bytes += result.actual_recovered_bytes
            else:
                failed_count += 1

            if state.session_id:
                try:
                    record_session_execution(
                        state.session_id,
                        result_dict,
                        home_dir=self.home_dir,
                    )
                except Exception:
                    pass

            if record_telemetry:
                self._record_telemetry_maintenance_safe(
                    action=action,
                    result=result,
                    session_id=state.session_id,
                )

        return {
            "cancelled": cancelled,
            "completed_count": completed_count,
            "failed_count": failed_count,
            "skipped_count": skipped_count,
            "rejected_ids": list(selection.rejected_ids),
            "total_actual_recovered_bytes": total_actual_recovered_bytes,
            "results": results,
        }

    def get_history_and_recovery(self, limit: int = 50) -> Dict[str, Any]:
        """Strictly read-only history, recovery summary, and trends snapshot."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")

        try:
            records = load_history(home_dir=self.home_dir)
            history = list(reversed(records))[:limit] if limit > 0 else []
        except (ValueError, OSError):
            history = []

        recovery = collect_recovery_summary(home_dir=self.home_dir)
        trends = self._get_trends_safe()

        return {
            "history": history,
            "recovery": recovery,
            "trends": trends,
        }

    def undo_last_action(self) -> Dict[str, Any]:
        """Delegate directly to `Actions.undo.undo_last_action`."""
        result = _undo_last_action(dry_run=False, home_dir=self.home_dir)
        return result.to_dict()

    def undo_action_by_id(self, action_id: str) -> Dict[str, Any]:
        """Delegate directly to `Actions.undo.undo_action`."""
        result = _undo_action(action_id, dry_run=False, home_dir=self.home_dir)
        return result.to_dict()
