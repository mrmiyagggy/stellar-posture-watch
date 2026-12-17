#!/usr/bin/env python3
"""Focused boundary tests for render_report.collect_findings (issue #236)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402
from render_report import Refused, collect_findings  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
PATH = Path("report.json")
ACCOUNT_ID = "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP"
FINGERPRINT = "b03faa6106f2405560196e0cad9e0bb74cab9c08d798877c0d795019bddd43d6"


def _finding(**overrides: object) -> dict:
    entry: dict = {
        "rule_id": "acct-missing",
        "severity": "high",
        "message": "the account was not found on this endpoint",
        "fingerprint": FINGERPRINT,
    }
    entry.update(overrides)
    return entry


def _report(*accounts: object) -> dict:
    return {
        "tool_version": "0.1.0-dev",
        "network": "Test SDF Network ; September 2015",
        "ledger": 100,
        "accounts": list(accounts),
        "exit_code": 1,
        "limits": "Gauge reads public ledger state only.",
    }


def _account(findings: object = None, *, account_id: object = ACCOUNT_ID) -> dict:
    account: dict = {"snapshot": {"id": account_id}}
    if findings is not None:
        account["findings"] = findings
    return account


class TestCollectFindings(unittest.TestCase):
    """Pin boundary and representative behaviour of collect_findings."""

    def _assert_refused(self, report: dict, message: str) -> None:
        with self.assertRaises(Refused) as ctx:
            collect_findings(report, PATH)
        self.assertEqual(str(ctx.exception), message)

    def test_representative_fixture_yields_one_typed_finding(self) -> None:
        report = json.loads((FIXTURES / "report-findings.json").read_text(encoding="utf-8"))
        result = collect_findings(report, PATH)
        self.assertEqual(
            result,
            [
                {
                    "account": "GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II",
                    "fingerprint": FINGERPRINT,
                    "message": "the account was not found on this endpoint, so it may never "
                    "have been created or it was merged",
                    "rule": "acct-missing",
                    "severity": "high",
                }
            ],
        )

    def test_boundary_no_accounts_returns_empty_list(self) -> None:
        self.assertEqual(collect_findings(_report(), PATH), [])

    def test_boundary_account_without_findings_returns_empty_list(self) -> None:
        for findings in (None, [], ()):
            with self.subTest(findings=findings):
                self.assertEqual(collect_findings(_report(_account(findings)), PATH), [])

    def test_boundary_one_finding_projects_exact_output_keys(self) -> None:
        report = _report(_account([_finding(accepted=True, evidence="ignored", account="other")]))
        result = collect_findings(report, PATH)
        self.assertEqual(
            result,
            [
                {
                    "account": ACCOUNT_ID,
                    "fingerprint": FINGERPRINT,
                    "message": "the account was not found on this endpoint",
                    "rule": "acct-missing",
                    "severity": "high",
                }
            ],
        )
        self.assertEqual(
            list(result[0]),
            ["account", "fingerprint", "message", "rule", "severity"],
        )

    def test_boundary_both_severities_are_collected(self) -> None:
        report = _report(
            _account(
                [
                    _finding(severity="warn", fingerprint="a" * 64),
                    _finding(severity="high", fingerprint="f" * 64),
                ]
            )
        )
        result = collect_findings(report, PATH)
        self.assertEqual([f["severity"] for f in result], ["warn", "high"])
        self.assertEqual([f["fingerprint"] for f in result], ["a" * 64, "f" * 64])

    def test_boundary_missing_or_empty_message_becomes_empty_string(self) -> None:
        entry = _finding()
        del entry["message"]
        report = _report(_account([entry, _finding(message=None), _finding(message="")]))
        self.assertEqual([f["message"] for f in collect_findings(report, PATH)], ["", "", ""])

    def test_boundary_non_string_message_is_stringified(self) -> None:
        report = _report(_account([_finding(message=7), _finding(message=False)]))
        self.assertEqual([f["message"] for f in collect_findings(report, PATH)], ["7", ""])

    def test_boundary_empty_snapshot_id_string_is_accepted(self) -> None:
        report = _report(_account([_finding()], account_id=""))
        self.assertEqual(collect_findings(report, PATH)[0]["account"], "")

    def test_boundary_account_not_an_object_is_refused(self) -> None:
        self._assert_refused(_report("not-an-object"), f"{PATH}: accounts[0] is not an object")
        self._assert_refused(_report(_account([]), 7), f"{PATH}: accounts[1] is not an object")

    def test_boundary_missing_or_invalid_snapshot_id_is_refused(self) -> None:
        for account in ({}, {"snapshot": None}, {"snapshot": "x"}, {"snapshot": {"id": 7}}):
            with self.subTest(account=account):
                self._assert_refused(_report(account), f"{PATH}: accounts[0] has no snapshot.id")

    def test_boundary_finding_not_an_object_is_refused(self) -> None:
        for entry in ("x", None, [], 7):
            with self.subTest(entry=entry):
                report = _report(_account([entry]))
                self._assert_refused(
                    report, f"{PATH}: accounts[0] has a finding that is not an object"
                )

    def test_boundary_unknown_severity_is_refused(self) -> None:
        for severity in ("critical", "", "HIGH", "info", None, 1):
            with self.subTest(severity=severity):
                report = _report(_account([_finding(severity=severity)]))
                self._assert_refused(
                    report,
                    f"{PATH}: accounts[0] has a finding with unknown severity {severity!r}",
                )
        missing = _finding()
        del missing["severity"]
        self._assert_refused(
            _report(_account([missing])),
            f"{PATH}: accounts[0] has a finding with unknown severity None",
        )

    def test_boundary_invalid_fingerprint_is_refused(self) -> None:
        for fingerprint in (
            "a" * 63,
            "a" * 65,
            "A" * 64,
            "g" * 64,
            "",
            None,
            123,
        ):
            with self.subTest(fingerprint=fingerprint):
                report = _report(_account([_finding(fingerprint=fingerprint)]))
                self._assert_refused(
                    report,
                    f"{PATH}: accounts[0] has a finding without a 64-character fingerprint, "
                    "so it cannot be tracked between runs",
                )
        missing = _finding()
        del missing["fingerprint"]
        self._assert_refused(
            _report(_account([missing])),
            f"{PATH}: accounts[0] has a finding without a 64-character fingerprint, "
            "so it cannot be tracked between runs",
        )

    def test_boundary_missing_or_empty_rule_id_is_refused(self) -> None:
        for rule_id in ("", None, 0):
            with self.subTest(rule_id=rule_id):
                report = _report(_account([_finding(rule_id=rule_id)]))
                self._assert_refused(report, f"{PATH}: accounts[0] has a finding with no rule_id")
        missing = _finding()
        del missing["rule_id"]
        self._assert_refused(
            _report(_account([missing])), f"{PATH}: accounts[0] has a finding with no rule_id"
        )

    def test_boundary_refusal_reports_the_offending_account_index(self) -> None:
        report = _report(_account([]), _account([_finding(severity="nope")]))
        self._assert_refused(
            report, f"{PATH}: accounts[1] has a finding with unknown severity 'nope'"
        )

    def test_representative_multiple_accounts_preserve_report_order(self) -> None:
        report = _report(
            _account([_finding(fingerprint="c" * 64, rule_id="flag-drift")], account_id="GA"),
            _account([_finding(fingerprint="d" * 64)], account_id="GB"),
        )
        result = collect_findings(report, PATH)
        self.assertEqual(
            [(f["account"], f["fingerprint"][0], f["rule"]) for f in result],
            [("GA", "c", "flag-drift"), ("GB", "d", "acct-missing")],
        )

    def test_symbol_is_exported_on_render_report(self) -> None:
        self.assertIs(render_report.collect_findings, collect_findings)


if __name__ == "__main__":
    unittest.main()
