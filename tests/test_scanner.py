"""Tests for anomaly scanner."""

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anomaly.scanner import scan_dir, find_anomalies, _human_size, _is_binary, _guess_language
from anomaly.cli import format_report


def test_scan_nonexistent():
    import pytest
    with pytest.raises(FileNotFoundError):
        scan_dir("/nonexistent/path/12345")


def test_scan_file_not_dir():
    import pytest
    f = tempfile.NamedTemporaryFile(delete=False)
    f.close()
    try:
        with pytest.raises(NotADirectoryError):
            scan_dir(f.name)
    finally:
        os.unlink(f.name)


def test_scan_empty_dir():
    with tempfile.TemporaryDirectory() as tmp:
        info = scan_dir(tmp)
        assert info == []


def test_scan_basic_files():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "readme.md").write_text("# hello")
        Path(tmp, "main.py").write_text("print('hi')")
        os.makedirs(Path(tmp, "sub"))
        Path(tmp, "sub", "data.json").write_text('{"key": "val"}')

        info = scan_dir(tmp)
        assert len(info) == 3
        paths = [i["path"] for i in info]
        assert "readme.md" in paths
        assert "main.py" in paths
        assert "sub/data.json" in paths


def test_scan_skips_git():
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(Path(tmp, ".git"))
        Path(tmp, ".git", "config").write_text("[core]")
        Path(tmp, "actual.py").write_text("real")

        info = scan_dir(tmp)
        paths = [i["path"] for i in info]
        assert "actual.py" in paths
        assert ".git/config" not in paths


def test_find_no_anomalies():
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(5):
            Path(tmp, f"file{i}.py").write_text("x" * 100)
        info = scan_dir(tmp)
        anom = find_anomalies(info)
        # Small files, no suspicious names, no world-writable
        assert len(anom) == 0


def test_empty_file_anomaly():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "empty.txt").write_text("")
        Path(tmp, "real.py").write_text("ok")
        Path(tmp, "real2.py").write_text("ok")
        info = scan_dir(tmp)
        anom = find_anomalies(info)
        types = [a["type"] for a in anom]
        assert "empty_file" in types


def test_suspicious_file_anomaly():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, ".env").write_text("SECRET=xxx")
        Path(tmp, "main.py").write_text("ok")
        Path(tmp, "utils.py").write_text("ok")
        info = scan_dir(tmp)
        anom = find_anomalies(info)
        types = [a["type"] for a in anom]
        assert "suspicious_file" in types


def test_oversized_file_anomaly():
    with tempfile.TemporaryDirectory() as tmp:
        # Create a file > 1MB
        big = "x" * (1024 * 1024 + 100)
        Path(tmp, "huge.py").write_text(big)
        for i in range(10):
            Path(tmp, f"normal{i}.py").write_text("x" * 100)
        info = scan_dir(tmp)
        anom = find_anomalies(info)
        types = [a["type"] for a in anom]
        assert "oversized_file" in types


def test_anomalies_have_severity():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, ".env").write_text("SECRET=xxx")
        Path(tmp, "a.py").write_text("ok")
        Path(tmp, "b.py").write_text("ok")
        info = scan_dir(tmp)
        anom = find_anomalies(info)
        for a in anom:
            assert "severity" in a
            assert a["severity"] in ("high", "medium", "low")


def test_json_output():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "a.py").write_text("code")
        Path(tmp, "b.py").write_text("code")
        info = scan_dir(tmp)
        anom = find_anomalies(info)
        js = json.dumps({"anomalies": anom})
        parsed = json.loads(js)
        assert "anomalies" in parsed


def test_human_size():
    assert _human_size(0) == "0 B"
    assert _human_size(500) == "500.0 B"
    assert _human_size(2048) == "2.0 KB"
    assert _human_size(1048576) == "1.0 MB"
    assert "GB" in _human_size(1073741824)


def test_is_binary():
    with tempfile.TemporaryDirectory() as tmp:
        text_file = Path(tmp, "text.txt")
        text_file.write_text("hello world\n")
        assert not _is_binary(text_file)

        bin_file = Path(tmp, "data.bin")
        bin_file.write_bytes(b"\x00\x01\x02\x03")
        assert _is_binary(bin_file)


def test_guess_language():
    assert _guess_language(".py") == "Python"
    assert _guess_language(".md") == "Markdown"
    assert _guess_language(".rs") == "Rust"
    assert _guess_language(".xyz") is None


def test_format_report_empty():
    report = format_report([], "/some/path")
    assert "No anomalies" in report


def test_format_report_with_items():
    anom = [
        {"type": "empty_file", "severity": "low", "file": "empty.txt", "detail": "File is empty"},
        {"type": "suspicious_file", "severity": "high", "file": ".env", "detail": "May contain secrets"},
    ]
    report = format_report(anom, "/test")
    assert "empty.txt" in report
    assert "suspicious" in report
    assert "2" in report
