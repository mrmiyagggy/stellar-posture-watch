#!/usr/bin/env python3
"""Focused boundary tests for render_report.read_report (issue #235)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402
from render_report import Refused, read_report  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
SIZE_LIMIT = 8 * 1024 * 1024
REQUIRED_KEYS = ("tool_version", "network", "ledger", "accounts", "exit_code", "limits")
MINIMAL = {
    "tool_version": "0.1.0-dev",
    "network": "Test SDF Network ; September 2015",
    "ledger": 42,
    "accounts": [],
    "exit_code": 0,
    "limits": "Gauge reads public ledger state only.",
}


class TestReadReport(unittest.TestCase):
    """Pin boundary and representative behaviour of read_report."""

    def setUp(self) -> None:
        self._directory = TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.tmp = Path(self._directory.name)

    def _write(self, name: str, raw: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(raw)
        return path

    def _padded_report(self, name: str, total: int) -> tuple[Path, int]:
        """A minimal valid report whose serialized bytes are exactly *total* long."""
        shell = json.dumps({**MINIMAL, "limits": ""}, separators=(",", ":")).encode("utf-8")
        padding = total - len(shell)
        self.assertGreater(padding, 0)
        raw = json.dumps({**MINIMAL, "limits": "x" * padding}, separators=(",", ":")).encode(
            "utf-8"
        )
        self.assertEqual(len(raw), total)
        return self._write(name, raw), padding

    def _assert_refused(self, path: Path, message: str) -> None:
        with self.assertRaises(Refused) as ctx:
            read_report(path)
        self.assertEqual(str(ctx.exception), message)

    def test_representative_fixture_is_returned_unchanged(self) -> None:
        fixture = FIXTURES / "report-findings.json"
        expected = json.loads(fixture.read_text(encoding="utf-8"))
        result = read_report(fixture)
        self.assertIsInstance(result, dict)
        self.assertEqual(result, expected)
        self.assertEqual(len(result["accounts"]), 2)

    def test_representative_extra_fields_pass_through(self) -> None:
        report = {**MINIMAL, "extra": {"nested": [1, 2, 3]}, "accounts": [{"snapshot": {}}]}
        result = read_report(self._write("extra.json", json.dumps(report).encode("utf-8")))
        self.assertEqual(result, report)

    def test_boundary_minimal_object_with_exact_required_keys_is_accepted(self) -> None:
        path = self._write("minimal.json", json.dumps(MINIMAL).encode("utf-8"))
        self.assertEqual(read_report(path), MINIMAL)

    def test_boundary_empty_file_is_refused_before_json_parsing(self) -> None:
        path = self._write("empty.json", b"")
        self._assert_refused(path, f"report {path}: is empty")

    def test_boundary_invalid_json_names_the_line(self) -> None:
        path = self._write("bad.json", b'{\n  "tool_version": "x",\n}\n')
        self._assert_refused(path, f"report {path}: is not valid JSON at line 3")

    def test_boundary_one_byte_invalid_json_is_refused(self) -> None:
        path = self._write("brace.json", b"{")
        self._assert_refused(path, f"report {path}: is not valid JSON at line 1")

    def test_boundary_exactly_eight_mib_is_accepted(self) -> None:
        path, padding = self._padded_report("limit.json", SIZE_LIMIT)
        result = read_report(path)
        self.assertEqual(len(result["limits"]), padding)
        self.assertEqual(result["ledger"], 42)

    def test_boundary_one_byte_over_eight_mib_is_refused(self) -> None:
        path, _ = self._padded_report("over.json", SIZE_LIMIT + 1)
        self._assert_refused(path, f"report {path}: {SIZE_LIMIT + 1} bytes is over the 8 MiB limit")

    def test_boundary_size_limit_is_checked_before_json_parsing(self) -> None:
        path = self._write("garbage.json", b"\xff" * (SIZE_LIMIT + 1))
        self._assert_refused(path, f"report {path}: {SIZE_LIMIT + 1} bytes is over the 8 MiB limit")

    def test_boundary_top_level_not_an_object_is_refused(self) -> None:
        path = self._write("array.json", json.dumps([MINIMAL]).encode("utf-8"))
        self._assert_refused(path, f"report {path}: the top level is not an object")

    def test_boundary_each_missing_required_key_is_named(self) -> None:
        for key in REQUIRED_KEYS:
            with self.subTest(key=key):
                report = {k: v for k, v in MINIMAL.items() if k != key}
                path = self._write(f"missing-{key}.json", json.dumps(report).encode("utf-8"))
                self._assert_refused(path, f"report {path}: is missing the {key!r} field")

    def test_boundary_empty_object_names_the_first_required_key(self) -> None:
        path = self._write("empty-object.json", b"{}")
        self._assert_refused(path, f"report {path}: is missing the 'tool_version' field")

    def test_boundary_accounts_not_an_array_is_refused(self) -> None:
        for value in ({}, None, "accounts", 3):
            with self.subTest(value=value):
                report = {**MINIMAL, "accounts": value}
                path = self._write("accounts.json", json.dumps(report).encode("utf-8"))
                self._assert_refused(path, f"report {path}: accounts is not an array")

    def test_boundary_missing_file_is_refused(self) -> None:
        path = self.tmp / "does-not-exist.json"
        with self.assertRaises(Refused) as ctx:
            read_report(path)
        message = str(ctx.exception)
        self.assertTrue(message.startswith(f"report {path}: cannot read it ("), message)
        self.assertTrue(message.endswith(")"), message)

    def test_boundary_directory_path_is_refused(self) -> None:
        with self.assertRaises(Refused) as ctx:
            read_report(self.tmp)
        self.assertIn(f"report {self.tmp}: cannot read it (", str(ctx.exception))

    def test_symbol_is_exported_on_render_report(self) -> None:
        self.assertIs(render_report.read_report, read_report)


if __name__ == "__main__":
    unittest.main()
