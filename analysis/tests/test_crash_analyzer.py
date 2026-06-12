"""Unit tests for crash_analyzer module."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from analysis.crash_analyzer import classify_crash, CrashReport


def test_classify_null_deref():
    assert classify_crash("NULL pointer dereference at 0x0000000") == "null_deref"


def test_classify_stack_overflow():
    assert classify_crash("stack overflow detected in thread") == "stack_overflow"


def test_classify_assertion():
    assert classify_crash("Assertion pdcp_count >= 0 failed") == "assertion"


def test_classify_oob_read():
    assert classify_crash("out-of-bounds read at offset 300") == "oob_read"


def test_classify_oob_write():
    assert classify_crash("heap-buffer-overflow detected in") == "oob_write"


def test_classify_unknown():
    assert classify_crash("unknown error code 0x42") == "unknown"


def test_crash_report_severity_null_deref():
    log = "NULL pointer dereference\nattack_module=rrc_reconfig\nchipset=X55"
    from pathlib import Path
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".log", mode="w", delete=False) as f:
        f.write(log)
        name = f.name
    report = __import__("analysis.crash_analyzer", fromlist=["parse_crash_log"]).parse_crash_log(Path(name))
    assert report.severity == "high"
    assert report.crash_type == "null_deref"
    os.unlink(name)
