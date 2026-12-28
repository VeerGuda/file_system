"""
benchmarks

Strictly read-only benchmarking, honest storage accounting, labeled cleanup
effectiveness evaluation, and manual cross-tool comparison utilities.
"""

from importlib import import_module

_LAZY_EXPORTS = {
    "APPROXIMATE_RECLAIM_RECIPES": ("benchmarks.cleanup_effectiveness", "APPROXIMATE_RECLAIM_RECIPES"),
    "REVERSIBLE_STAGED_ACTIONS": ("benchmarks.cleanup_effectiveness", "REVERSIBLE_STAGED_ACTIONS"),
    "VALID_REVIEW_LABELS": ("benchmarks.cleanup_effectiveness", "VALID_REVIEW_LABELS"),
    "compute_storage_accounting": ("benchmarks.cleanup_effectiveness", "compute_storage_accounting"),
    "evaluate_labeled_candidates": ("benchmarks.cleanup_effectiveness", "evaluate_labeled_candidates"),
    "load_labeled_review": ("benchmarks.cleanup_effectiveness", "load_labeled_review"),
    "ALLOWED_OBSERVATION_SOURCES": ("benchmarks.comparison", "ALLOWED_OBSERVATION_SOURCES"),
    "AutomatedToolExecutionError": ("benchmarks.comparison", "AutomatedToolExecutionError"),
    "ToolComparisonEntry": ("benchmarks.comparison", "ToolComparisonEntry"),
    "compare_tools": ("benchmarks.comparison", "compare_tools"),
    "format_comparison_table": ("benchmarks.comparison", "format_comparison_table"),
    "refuse_automated_cleaner_execution": ("benchmarks.comparison", "refuse_automated_cleaner_execution"),
    "benchmark_scan": ("benchmarks.scan_performance", "benchmark_scan"),
    "format_performance_report": ("benchmarks.scan_performance", "format_performance_report"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str):
    if name in _LAZY_EXPORTS:
        module_name, attr_name = _LAZY_EXPORTS[name]
        module = import_module(module_name)
        value = getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(__all__))
