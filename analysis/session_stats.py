"""Aggregate statistics across multiple fuzzing sessions."""
from __future__ import annotations
from pathlib import Path
from .crash_analyzer import summarize_session


def aggregate_sessions(root_dir: Path) -> dict:
    """Walk session subdirectories and merge crash summaries."""
    total = {"total_crashes": 0, "by_type": {}, "by_severity": {}, "critical_count": 0}
    sessions = 0
    for session_dir in sorted(root_dir.iterdir()):
        if not session_dir.is_dir():
            continue
        summary = summarize_session(session_dir)
        sessions += 1
        total["total_crashes"] += summary["total_crashes"]
        total["critical_count"] += summary["critical_count"]
        for k, v in summary["by_type"].items():
            total["by_type"][k] = total["by_type"].get(k, 0) + v
        for k, v in summary["by_severity"].items():
            total["by_severity"][k] = total["by_severity"].get(k, 0) + v
    total["sessions"] = sessions
    return total
