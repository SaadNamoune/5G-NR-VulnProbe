"""Analyze modem crash dumps from 5G NR fuzzing sessions."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CrashReport:
    session_id: str
    attack_module: str
    target_chipset: str
    crash_type: str
    pdu_mutation: str
    reproduction_steps: list[str] = field(default_factory=list)
    cve_candidate: str = ""
    severity: str = "unknown"


_CRASH_PATTERNS = {
    "null_deref": re.compile(r"NULL pointer dereference|SIGSEGV at 0x0+\b"),
    "stack_overflow": re.compile(r"stack overflow|stack smashing detected"),
    "assertion": re.compile(r"Assertion.*failed|assert\("),
    "oob_read": re.compile(r"out.of.bounds read|buffer over.read", re.I),
    "oob_write": re.compile(r"out.of.bounds write|heap.buffer.overflow", re.I),
}

_SEVERITY_MAP = {
    "null_deref": "high",
    "stack_overflow": "critical",
    "assertion": "medium",
    "oob_read": "high",
    "oob_write": "critical",
}


def classify_crash(log_text: str) -> str:
    for crash_type, pattern in _CRASH_PATTERNS.items():
        if pattern.search(log_text):
            return crash_type
    return "unknown"


def parse_crash_log(path: Path) -> CrashReport:
    text = path.read_text(errors="replace")
    crash_type = classify_crash(text)
    return CrashReport(
        session_id=path.stem,
        attack_module=_extract_field(text, "attack_module") or "unknown",
        target_chipset=_extract_field(text, "chipset") or "unknown",
        crash_type=crash_type,
        pdu_mutation=_extract_field(text, "pdu_mutation") or "",
        severity=_SEVERITY_MAP.get(crash_type, "unknown"),
    )


def _extract_field(text: str, field: str) -> str:
    m = re.search(rf"{field}[=:]\s*([^\n]+)", text, re.I)
    return m.group(1).strip() if m else ""


def summarize_session(crash_dir: Path) -> dict[str, Any]:
    reports = [parse_crash_log(p) for p in crash_dir.glob("*.log")]
    by_type: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for r in reports:
        by_type[r.crash_type] = by_type.get(r.crash_type, 0) + 1
        by_severity[r.severity] = by_severity.get(r.severity, 0) + 1
    return {
        "total_crashes": len(reports),
        "by_type": by_type,
        "by_severity": by_severity,
        "critical_count": by_severity.get("critical", 0),
    }
