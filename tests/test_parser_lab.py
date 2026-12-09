from __future__ import annotations

import socket
import unittest
from unittest.mock import patch

from nubl.core.parser_lab import (
    MAX_CASES,
    MAX_FIELD_BYTES,
    MAX_INPUT_BYTES,
    MAX_RECORDS,
    compare_bytes,
    run_differential,
    strict_parser,
    tolerant_parser,
)


class ParserDifferentialLabTests(unittest.TestCase):
    def test_unambiguous_valid_records_agree(self):
        case = compare_bytes(b"alpha=one\nbeta=two\n", "valid")
        self.assertEqual(case.status, "agree")
        self.assertEqual(case.left.records, (("alpha", "one"), ("beta", "two")))
        self.assertEqual(case.left.records, case.right.records)

    def test_whitespace_and_duplicate_key_are_disputed(self):
        report = run_differential({
            "whitespace": b" key = value \n",
            "duplicate": b"mode=first\nmode=last\n",
        })
        self.assertEqual(report.total, 2)
        self.assertEqual(report.disputed, 2)
        self.assertTrue(all(case.status == "disputed" for case in report.cases))
        self.assertEqual(report.cases[1].left.error, "duplicate_key_2")
        self.assertEqual(report.cases[1].right.records, (("mode", "last"),))
        self.assertNotIn("vulnerability", report.cases[1].reason)

    def test_malformed_bytes_have_bounded_and_distinct_outcomes(self):
        invalid_utf8 = compare_bytes(b"name=ok\xff\n", "invalid-utf8")
        self.assertEqual(invalid_utf8.status, "disputed")
        self.assertEqual(invalid_utf8.left.error, "invalid_utf8")
        self.assertEqual(invalid_utf8.right.records, (("name", "ok\ufffd"),))

        missing_delimiter = compare_bytes(b"not-a-record\n", "missing-delimiter")
        self.assertEqual(missing_delimiter.left.error, "missing_delimiter_1")
        self.assertEqual(missing_delimiter.right.error, "missing_delimiter_1")
        self.assertEqual(missing_delimiter.status, "agree")

        nul = compare_bytes(b"name=ok\x00\n", "nul")
        self.assertEqual(nul.left.error, "nul_record_1")
        self.assertEqual(nul.right.error, "nul_record_1")
        self.assertEqual(nul.status, "agree")

    def test_size_record_and_field_constraints(self):
        self.assertEqual(strict_parser(b"a=b" * (MAX_INPUT_BYTES // 3 + 1)).error, "input_too_large")
        self.assertEqual(tolerant_parser(b"a=b" * (MAX_INPUT_BYTES // 3 + 1)).error, "input_too_large")

        many = b"\n".join(f"k{i}=v".encode() for i in range(MAX_RECORDS + 1))
        self.assertEqual(strict_parser(many).error, "too_many_records")
        self.assertEqual(tolerant_parser(many).error, "too_many_records")

        long_value = b"k=" + b"x" * (MAX_FIELD_BYTES + 1)
        self.assertEqual(strict_parser(long_value).error, "field_too_large_1")
        self.assertEqual(tolerant_parser(long_value).error, "field_too_large_1")

    def test_type_constraint_and_determinism(self):
        self.assertEqual(strict_parser("a=b").error, "input_not_bytes")  # type: ignore[arg-type]
        self.assertEqual(tolerant_parser(bytearray(b"a=b")).error, "input_not_bytes")  # type: ignore[arg-type]
        payload = b"x=1\ny=2\n"
        first = compare_bytes(payload, "repeat")
        second = compare_bytes(payload, "repeat")
        self.assertEqual(first, second)
        self.assertEqual(len(first.payload_sha256), 64)

    def test_report_order_and_no_network_access(self):
        cases = (("b", b"b=2"), ("a", b"a=1"))
        blocked = AssertionError("network access is forbidden in parser lab")
        with patch.object(socket, "getaddrinfo", side_effect=blocked), patch.object(
            socket, "create_connection", side_effect=blocked
        ):
            report = run_differential(cases)
        self.assertEqual([case.case_id for case in report.cases], ["b", "a"])
        self.assertEqual(report.disputed, 0)

    def test_case_count_is_bounded(self):
        cases = tuple((f"case-{index}", b"key=value") for index in range(MAX_CASES + 1))
        with self.assertRaisesRegex(ValueError, "تجاوز الحد"):
            run_differential(cases)


if __name__ == "__main__":
    unittest.main()
