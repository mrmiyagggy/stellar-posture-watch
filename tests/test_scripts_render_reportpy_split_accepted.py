#!/usr/bin/env python3
"""Focused boundary tests for render_report.split_accepted (issue #237)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402
from render_report import Finding, collect_findings, split_accepted  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
FP_A = "a" * 64
FP_B = "b" * 64
FP_C = "c" * 64
FIXTURE_FINGERPRINT = "b03faa6106f2405560196e0cad9e0bb74cab9c08d798877c0d795019bddd43d6"


def _finding(fingerprint: str, account: str = "GA", rule: str = "acct-missing") -> Finding:
    return {
        "account": account,
        "fingerprint": fingerprint,
        "message": "message",
        "rule": rule,
        "severity": "high",
    }


def _report(*accounts: object) -> dict:
    return {
        "tool_version": "0.1.0-dev",
        "network": "Test SDF Network ; September 2015",
        "ledger": 100,
        "accounts": list(accounts),
        "exit_code": 1,
        "limits": "Gauge reads public ledger state only.",
    }


def _account(*entries: object, findings: object = None) -> dict:
    account: dict = {"snapshot": {"id": "GA"}}
    if findings is not None:
        account["findings"] = findings
    else:
        account["findings"] = list(entries)
    return account


def _accept(fingerprint: object, **overrides: object) -> dict:
    entry: dict = {"rule_id": "acct-missing", "fingerprint": fingerprint, "accepted": True}
    entry.update(overrides)
    return entry


class TestSplitAccepted(unittest.TestCase):
    """Pin boundary and representative behaviour of split_accepted."""

    def test_representative_fixture_moves_the_accepted_finding_out_of_open(self) -> None:
        fixture = FIXTURES / "report-accepted.json"
        report = json.loads(fixture.read_text(encoding="utf-8"))
        all_findings = collect_findings(report, fixture)
        open_only, accepted = split_accepted(report, all_findings)
        self.assertEqual(open_only, [])
        self.assertEqual(
            accepted,
            [
                {
                    "account": "GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II",
                    "fingerprint": FIXTURE_FINGERPRINT,
                    "message": "the account was not found on this endpoint, so it may never "
                    "have been created or it was merged",
                    "rule": "acct-missing",
                    "severity": "high",
                }
            ],
        )

    def test_representative_mixed_findings_split_and_keep_order(self) -> None:
        report = _report(_account(_accept(FP_B), _accept(FP_A, accepted=False)))
        findings = [_finding(FP_A), _finding(FP_B), _finding(FP_C)]
        open_only, accepted = split_accepted(report, findings)
        self.assertEqual([f["fingerprint"] for f in open_only], [FP_A, FP_C])
        self.assertEqual([f["fingerprint"] for f in accepted], [FP_B])

    def test_representative_no_accept_entries_keeps_everything_open(self) -> None:
        report = _report(_account(_accept(FP_A, accepted=False)))
        findings = [_finding(FP_A), _finding(FP_B)]
        open_only, accepted = split_accepted(report, findings)
        self.assertEqual(open_only, findings)
        self.assertEqual(accepted, [])

    def test_boundary_empty_open_findings_returns_two_empty_lists(self) -> None:
        report = _report(_account(_accept(FP_A)))
        self.assertEqual(split_accepted(report, []), ([], []))

    def test_boundary_no_accounts_leaves_all_findings_open(self) -> None:
        findings = [_finding(FP_A), _finding(FP_B)]
        open_only, accepted = split_accepted(_report(), findings)
        self.assertEqual(open_only, findings)
        self.assertEqual(accepted, [])

    def test_boundary_accepted_must_be_exactly_true(self) -> None:
        for value in (1, "true", [1], None, 0, "yes"):
            with self.subTest(accepted=value):
                report = _report(_account(_accept(FP_A, accepted=value)))
                open_only, accepted = split_accepted(report, [_finding(FP_A)])
                self.assertEqual(open_only, [_finding(FP_A)])
                self.assertEqual(accepted, [])

    def test_boundary_non_dict_and_none_findings_entries_are_ignored(self) -> None:
        report = _report(_account("x", None, [], _accept(FP_A)))
        open_only, accepted = split_accepted(report, [_finding(FP_A), _finding(FP_B)])
        self.assertEqual([f["fingerprint"] for f in open_only], [FP_B])
        self.assertEqual([f["fingerprint"] for f in accepted], [FP_A])

    def test_boundary_account_without_findings_key_is_skipped(self) -> None:
        report = _report({"snapshot": {"id": "GA"}}, _account(findings=None))
        report["accounts"][1].pop("findings")
        open_only, accepted = split_accepted(report, [_finding(FP_A)])
        self.assertEqual(open_only, [_finding(FP_A)])
        self.assertEqual(accepted, [])

    def test_boundary_match_is_keyed_on_fingerprint_alone(self) -> None:
        accept = _accept(FP_A, rule_id="a-different-rule", severity="warn", account="GB")
        report = _report(_account(accept))
        finding = _finding(FP_A, account="GC", rule="flag-drift")
        open_only, accepted = split_accepted(report, [finding])
        self.assertEqual(open_only, [])
        self.assertEqual(accepted, [finding])

    def test_boundary_accept_entry_matches_finding_from_another_account(self) -> None:
        report = _report(_account(_accept(FP_A)), _account())
        finding = _finding(FP_A, account="GB")
        open_only, accepted = split_accepted(report, [finding])
        self.assertEqual(open_only, [])
        self.assertEqual(accepted, [finding])

    def test_boundary_fingerprint_is_coerced_with_str(self) -> None:
        report = _report(_account(_accept(123)))
        finding = _finding("123")
        open_only, accepted = split_accepted(report, [finding])
        self.assertEqual(open_only, [])
        self.assertEqual(accepted, [finding])

    def test_boundary_accept_entry_without_fingerprint_accepts_nothing(self) -> None:
        report = _report(_account({"rule_id": "acct-missing", "accepted": True}))
        open_only, accepted = split_accepted(report, [_finding(FP_A), _finding(FP_B)])
        self.assertEqual([f["fingerprint"] for f in open_only], [FP_A, FP_B])
        self.assertEqual(accepted, [])

    def test_boundary_every_duplicate_of_an_accepted_fingerprint_is_accepted(self) -> None:
        report = _report(_account(_accept(FP_A)))
        first, second = _finding(FP_A, account="GA"), _finding(FP_A, account="GB")
        open_only, accepted = split_accepted(report, [first, second])
        self.assertEqual(open_only, [])
        self.assertEqual(accepted, [first, second])

    def test_boundary_inputs_are_not_mutated_and_objects_are_reused(self) -> None:
        report = _report(_account(_accept(FP_A)))
        findings = [_finding(FP_B), _finding(FP_A)]
        open_only, accepted = split_accepted(report, findings)
        self.assertEqual([f["fingerprint"] for f in findings], [FP_B, FP_A])
        self.assertIs(open_only[0], findings[0])
        self.assertIs(accepted[0], findings[1])

    def test_symbol_is_exported_on_render_report(self) -> None:
        self.assertIs(render_report.split_accepted, split_accepted)


if __name__ == "__main__":
    unittest.main()
