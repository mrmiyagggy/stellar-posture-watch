#!/usr/bin/env python3
"""Focused boundary tests for render_report.encode_state (issue #238)."""

from __future__ import annotations

import base64
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402
from render_report import (  # noqa: E402
    MARKER_PREFIX,
    MARKER_SUFFIX,
    MAX_MARKER_CHARS,
    MAX_STATE_ENTRIES,
    Finding,
    decode_state,
    encode_state,
)

PAYLOAD_RE = re.compile(r"^[A-Za-z0-9_-]+$")
FIXTURE_FINDING: Finding = {
    "account": "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP",
    "fingerprint": "b03faa6106f2405560196e0cad9e0bb74cab9c08d798877c0d795019bddd43d6",
    "message": "the account was not found on this endpoint, so it may never have been created "
    "or it was merged",
    "rule": "acct-missing",
    "severity": "high",
}
FIXTURE_ENCODED = (
    "W3siYWNjb3VudCI6IkdCUUhYWURFSkQ2TkVJVVE1TllEQlZOVFJDQUNKWE1MTzMySlVRSEJHTzUy"
    "NE5NVllPTUlONUNQIiwiZmluZ2VycHJpbnQiOiJiMDNmYWE2MTA2ZjI0MDU1NjAxOTZlMGNhZDll"
    "MGJiNzRjYWI5YzA4ZDc5ODg3N2MwZDc5NTAxOWJkZGQ0M2Q2IiwibWVzc2FnZSI6InRoZSBhY2Nv"
    "dW50IHdhcyBub3QgZm91bmQgb24gdGhpcyBlbmRwb2ludCwgc28gaXQgbWF5IG5ldmVyIGhhdmUg"
    "YmVlbiBjcmVhdGVkIG9yIGl0IHdhcyBtZXJnZWQiLCJydWxlIjoiYWNjdC1taXNzaW5nIiwic2V2"
    "ZXJpdHkiOiJoaWdoIn1d"
)


def _finding(fingerprint: str, message: str = "m") -> Finding:
    return {
        "account": "GA",
        "fingerprint": fingerprint,
        "message": message,
        "rule": "r",
        "severity": "high",
    }


def _marker(encoded: str) -> str:
    return f"{MARKER_PREFIX}{encoded}{MARKER_SUFFIX}"


def _independent_encoding(findings: list[Finding]) -> str:
    payload = json.dumps(findings, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")


class TestEncodeState(unittest.TestCase):
    """Pin boundary and representative behaviour of encode_state."""

    def test_constants_stay_pinned(self) -> None:
        self.assertEqual(MAX_STATE_ENTRIES, 200)
        self.assertEqual(MAX_MARKER_CHARS, 20_000)
        self.assertEqual(MARKER_PREFIX, "<!-- posture-watch:state v1 ")
        self.assertEqual(MARKER_SUFFIX, " -->")

    def test_boundary_empty_findings_returns_empty_array_payload(self) -> None:
        self.assertEqual(encode_state([]), ("W10", 0))
        self.assertEqual(encode_state([], 0), ("W10", 0))
        self.assertEqual(encode_state([], 1), ("W10", 0))

    def test_representative_single_finding_pins_exact_payload(self) -> None:
        encoded, omitted = encode_state([FIXTURE_FINDING])
        self.assertEqual(encoded, FIXTURE_ENCODED)
        self.assertEqual(omitted, 0)
        self.assertRegex(encoded, PAYLOAD_RE)
        self.assertTrue(_marker(encoded).endswith(MARKER_SUFFIX))
        self.assertEqual(decode_state(_marker(encoded)), [FIXTURE_FINDING])

    def test_boundary_zero_budget_omits_every_finding(self) -> None:
        for count in (1, 3):
            with self.subTest(count=count):
                findings = [_finding(f"{i:064x}") for i in range(count)]
                encoded, omitted = encode_state(findings, 0)
                self.assertEqual(encoded, "W10")
                self.assertEqual(omitted, count)
                self.assertEqual(decode_state(_marker(encoded)), [])

    def test_boundary_budget_equal_to_count_omits_nothing(self) -> None:
        findings = [_finding(f"{i:064x}") for i in range(3)]
        encoded, omitted = encode_state(findings, 3)
        self.assertEqual(omitted, 0)
        self.assertEqual(
            decode_state(_marker(encoded)), sorted(findings, key=lambda f: f["fingerprint"])
        )

    def test_boundary_budget_one_below_count_omits_the_highest_fingerprint(self) -> None:
        findings = [_finding("c" * 64), _finding("a" * 64), _finding("b" * 64)]
        ordered = sorted(findings, key=lambda f: f["fingerprint"])
        encoded, omitted = encode_state(findings, 2)
        self.assertEqual(omitted, 1)
        self.assertEqual(encoded, _independent_encoding(ordered[:2]))
        self.assertEqual(decode_state(_marker(encoded)), ordered[:2])

    def test_boundary_budget_above_count_omits_nothing(self) -> None:
        findings = [_finding("a" * 64), _finding("b" * 64)]
        encoded, omitted = encode_state(findings, 5)
        self.assertEqual(omitted, 0)
        self.assertEqual(encoded, _independent_encoding(findings))

    def test_boundary_default_budget_is_max_state_entries(self) -> None:
        findings = [_finding(f"{i:064x}") for i in range(3)]
        self.assertEqual(encode_state(findings), encode_state(findings, MAX_STATE_ENTRIES))
        self.assertEqual(encode_state(findings)[1], 0)

    def test_boundary_marker_at_exactly_max_chars_is_kept(self) -> None:
        max_encoded = MAX_MARKER_CHARS - len(MARKER_PREFIX) - len(MARKER_SUFFIX)
        payload_length = max_encoded * 3 // 4
        base = len(json.dumps([_finding("a" * 64, "")], separators=(",", ":"), sort_keys=True))
        finding = _finding("a" * 64, "x" * (payload_length - base))
        encoded, omitted = encode_state([finding])
        self.assertEqual(len(_marker(encoded)), MAX_MARKER_CHARS)
        self.assertEqual(omitted, 0)
        self.assertEqual(decode_state(_marker(encoded)), [finding])

    def test_boundary_one_byte_over_max_chars_drops_the_finding(self) -> None:
        max_encoded = MAX_MARKER_CHARS - len(MARKER_PREFIX) - len(MARKER_SUFFIX)
        payload_length = max_encoded * 3 // 4
        base = len(json.dumps([_finding("a" * 64, "")], separators=(",", ":"), sort_keys=True))
        finding = _finding("a" * 64, "x" * (payload_length - base + 1))
        encoded, omitted = encode_state([finding])
        self.assertEqual(encoded, "W10")
        self.assertEqual(omitted, 1)
        self.assertEqual(decode_state(_marker(encoded)), [])

    def test_boundary_oversized_set_shrinks_by_an_eighth_and_counts_omitted(self) -> None:
        findings = [_finding(f"{i:064x}", "x" * 2000) for i in range(8)]
        ordered = sorted(findings, key=lambda f: f["fingerprint"])
        encoded, omitted = encode_state(findings)
        self.assertEqual(omitted, 2)
        self.assertEqual(encoded, _independent_encoding(ordered[:6]))
        self.assertLessEqual(len(_marker(encoded)), MAX_MARKER_CHARS)
        self.assertEqual(decode_state(_marker(encoded)), ordered[:6])

    def test_boundary_oversized_set_under_count_budget_behaves_identically(self) -> None:
        findings = [_finding(f"{i:064x}", "x" * 2000) for i in range(8)]
        self.assertEqual(encode_state(findings, 7), encode_state(findings))
        self.assertEqual(encode_state(findings, 6), encode_state(findings))

    def test_representative_unsorted_input_is_encoded_in_fingerprint_order(self) -> None:
        unsorted = [_finding("b" * 64), _finding("a" * 64)]
        ordered = [_finding("a" * 64), _finding("b" * 64)]
        encoded, omitted = encode_state(unsorted)
        self.assertEqual(omitted, 0)
        self.assertEqual(encoded, _independent_encoding(ordered))
        self.assertEqual(decode_state(_marker(encoded)), ordered)
        self.assertEqual([f["fingerprint"] for f in unsorted], ["b" * 64, "a" * 64])

    def test_boundary_hostile_and_non_ascii_content_round_trips_without_breaking_marker(
        self,
    ) -> None:
        finding = _finding("f" * 64, "a --> b <i>@all</i> `x` café \n --")
        encoded, omitted = encode_state([finding])
        self.assertEqual(omitted, 0)
        self.assertRegex(encoded, PAYLOAD_RE)
        self.assertNotIn("<", encoded)
        self.assertNotIn(">", encoded)
        self.assertNotIn(" ", encoded)
        self.assertNotIn("café", encoded)
        self.assertEqual(_marker(encoded).count("-->"), 1)
        self.assertTrue(_marker(encoded).endswith(MARKER_SUFFIX))
        self.assertEqual(decode_state(_marker(encoded)), [finding])

    def test_symbol_is_exported_on_render_report(self) -> None:
        self.assertIs(render_report.encode_state, encode_state)


if __name__ == "__main__":
    unittest.main()
