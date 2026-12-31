"""
ui

Framework-agnostic UI controller and view-model package for the
File Cleanup / System Inspector prototype.
"""

from ui.controller import (
    VALID_CANDIDATE_BUCKETS,
    CandidateRow,
    MaintenanceController,
    ScanState,
    SelectionSummary,
)

__all__ = [
    "VALID_CANDIDATE_BUCKETS",
    "CandidateRow",
    "MaintenanceController",
    "ScanState",
    "SelectionSummary",
]
