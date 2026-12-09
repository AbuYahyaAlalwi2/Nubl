from __future__ import annotations

import socket
import unittest
from unittest.mock import patch

from nubl.core.hypothesis_lab import (
    HypothesisInputError,
    MAX_EVIDENCE_IDS_PER_HYPOTHESIS,
    MAX_SIGNALS,
    Hypothesis,
    Signal,
    SignalProvenance,
    generate_hypotheses,
)


def signal(signal_id: str, kind: str, *evidence: str) -> Signal:
    reasons = {
        "role_flow": "role_parity_gap",
        "state_flow": "state_transition_gap",
        "ui_api": "interface_contract_gap",
        "version_behavior": "version_parity_gap",
        "undocumented_path": "documentation_gap",
    }
    return Signal(signal_id, kind, tuple(evidence), reasons[kind])


class HypothesisLabTests(unittest.TestCase):
    def test_supported_signals_produce_bounded_review_prompts(self):
        result = generate_hypotheses((
            signal("z", "ui_api", "ev-b", "ev-a"),
            signal("a", "role_flow", "ev-role"),
        ))
        self.assertEqual([item.rule_id for item in result], ["HL.role-parity", "HL.interface-contract"])
        self.assertIsInstance(result[0], Hypothesis)
        self.assertEqual(result[1].evidence_ids, ("ev-a", "ev-b"))
        self.assertEqual(result[0].signal_ids, ("a",))
        self.assertEqual(result[1].signal_ids, ("z",))
        self.assertEqual(result[0].provenance, (SignalProvenance("a", ("ev-role",)),))
        self.assertEqual(result[0].rule_version, "1")
        self.assertIn("human_review_required", result[0].review_requirements)
        self.assertIn("stop_on_missing_authorization", result[0].stop_conditions)

    def test_provenance_keeps_each_signal_evidence_link(self):
        result = generate_hypotheses((
            signal("signal-a", "state_flow", "e-a1", "shared"),
            signal("signal-b", "state_flow", "e-b1", "shared"),
        ))[0]
        self.assertEqual(result.evidence_ids, ("e-a1", "e-b1", "shared"))
        self.assertEqual(result.signal_ids, ("signal-a", "signal-b"))
        self.assertEqual(result.provenance, (
            SignalProvenance("signal-a", ("e-a1", "shared")),
            SignalProvenance("signal-b", ("e-b1", "shared")),
        ))

    def test_duplicate_signal_id_keeps_each_occurrence_in_input_order(self):
        result = generate_hypotheses((
            signal("same", "role_flow", "e-2"),
            signal("same", "role_flow", "e-1"),
        ))[0]
        self.assertEqual(result.signal_ids, ("same",))
        self.assertEqual(result.evidence_ids, ("e-1", "e-2"))
        self.assertEqual(result.provenance, (
            SignalProvenance("same", ("e-2",)),
            SignalProvenance("same", ("e-1",)),
        ))

    def test_dedup_and_stable_output_are_independent_of_input_order(self):
        left = generate_hypotheses((
            signal("b", "state_flow", "e2", "e1"),
            signal("a", "state_flow", "e1", "e2"),
            signal("c", "version_behavior", "e3"),
        ))
        right = generate_hypotheses(tuple(reversed((
            signal("c", "version_behavior", "e3"),
            signal("a", "state_flow", "e1", "e2"),
            signal("b", "state_flow", "e2", "e1"),
        ))))
        self.assertEqual(left, right)
        self.assertEqual(left[0].evidence_ids, ("e1", "e2"))
        self.assertEqual(left[0].signal_ids, ("a", "b"))
        self.assertEqual(left[0].provenance[0].signal_id, "b")

    def test_signal_ids_and_evidence_ids_are_returned_literally(self):
        sensitive_signal_id = "secret-record-2026"
        sensitive_evidence_id = "customer-metadata-42"
        result = generate_hypotheses((signal(
            sensitive_signal_id, "role_flow", sensitive_evidence_id,
        ),))
        self.assertEqual(result[0].signal_ids, (sensitive_signal_id,))
        self.assertEqual(result[0].evidence_ids, (sensitive_evidence_id,))
        self.assertEqual(result[0].provenance[0].evidence_ids, (sensitive_evidence_id,))

    def test_wrong_types_and_unstructured_input_fail_closed(self):
        with self.assertRaises(TypeError):
            generate_hypotheses("role_flow")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            generate_hypotheses(({"kind": "role_flow"},))  # type: ignore[arg-type]
        self.assertEqual(generate_hypotheses((signal("x", "role_flow", "ev"),))[0].rule_id, "HL.role-parity")

    def test_invalid_provenance_and_mismatched_reason_are_rejected(self):
        with self.assertRaises(ValueError):
            generate_hypotheses((signal("x", "role_flow", "bad id"),))
        with self.assertRaises(ValueError):
            generate_hypotheses((Signal("x", "role_flow", ("ev",), "state_transition_gap"),))
        with self.assertRaises(ValueError):
            generate_hypotheses((Signal("x", "role_flow", ("ev", "ev"), "role_parity_gap"),))

    def test_unhashable_kind_and_reason_code_fail_with_controlled_error(self):
        with self.assertRaises(ValueError):
            generate_hypotheses((Signal("x", [], ("ev",), "role_parity_gap"),))  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            generate_hypotheses((Signal("x", "role_flow", ("ev",), []),))  # type: ignore[arg-type]

    def test_infinite_iterable_is_bounded_during_iteration(self):
        calls = 0

        def infinite_signals():
            nonlocal calls
            while True:
                calls += 1
                yield signal(f"s{calls}", "role_flow", f"e{calls}")

        with self.assertRaisesRegex(ValueError, "count exceeds"):
            generate_hypotheses(infinite_signals())
        self.assertEqual(calls, MAX_SIGNALS + 1)

    def test_iterator_failures_are_uniform_include_position_only_and_have_no_context(self):
        class BrokenIterator:
            def __iter__(self):
                return self

            def __next__(self):
                raise RuntimeError("secret iterator payload")

        with self.assertRaisesRegex(HypothesisInputError, r"position 0") as caught:
            generate_hypotheses(BrokenIterator())
        self.assertNotIn("secret iterator payload", str(caught.exception))
        self.assertIsNone(caught.exception.__context__)

        class BrokenIterable:
            def __iter__(self):
                raise RuntimeError("secret iterable payload")

        with self.assertRaisesRegex(HypothesisInputError, r"position 0") as caught:
            generate_hypotheses(BrokenIterable())
        self.assertNotIn("secret iterable payload", str(caught.exception))
        self.assertIsNone(caught.exception.__context__)

    def test_exact_signal_limit_is_accepted_and_next_probe_is_rejected(self):
        accepted = tuple(signal(f"s{i}", "role_flow", "shared") for i in range(MAX_SIGNALS))
        self.assertEqual(len(generate_hypotheses(accepted)[0].provenance), MAX_SIGNALS)

        too_many = accepted + (signal("s64", "role_flow", "e64"),)
        with self.assertRaisesRegex(ValueError, "count exceeds"):
            generate_hypotheses(too_many)

    def test_base_exception_from_iterator_is_not_intercepted(self):
        class FatalIterator:
            def __iter__(self):
                return self

            def __next__(self):
                raise KeyboardInterrupt("must propagate")

        with self.assertRaises(KeyboardInterrupt):
            generate_hypotheses(FatalIterator())

    def test_bounds(self):
        many = tuple(signal(f"s{i}", "role_flow", f"e{i}") for i in range(MAX_SIGNALS + 1))
        with self.assertRaisesRegex(ValueError, "count exceeds"):
            generate_hypotheses(many)
        too_many_evidence = tuple(f"e{i}" for i in range(MAX_EVIDENCE_IDS_PER_HYPOTHESIS + 1))
        with self.assertRaisesRegex(ValueError, "invalid evidence_ids count"):
            generate_hypotheses((Signal("s", "role_flow", too_many_evidence, "role_parity_gap"),))

    def test_union_over_hypothesis_evidence_limit_is_expected(self):
        left = signal("left", "role_flow", *(f"e-left-{i}" for i in range(8)))
        middle = signal("middle", "role_flow", *(f"e-middle-{i}" for i in range(8)))
        right = signal("right", "role_flow", *(f"e-right-{i}" for i in range(8)))
        with self.assertRaisesRegex(ValueError, "hypothesis evidence count exceeds"):
            generate_hypotheses((left, middle, right))

    def test_no_network_or_side_effects_and_no_raw_text_in_output(self):
        item = signal("s", "ui_api", "metadata-id")
        blocked = AssertionError("network access is forbidden")
        with patch.object(socket, "getaddrinfo", side_effect=blocked), patch.object(
            socket, "create_connection", side_effect=blocked
        ):
            first = generate_hypotheses((item,))
            second = generate_hypotheses((item,))
        self.assertEqual(first, second)
        self.assertNotIn("http", repr(first).lower())
        self.assertNotIn("finding", repr(first).lower())


if __name__ == "__main__":
    unittest.main()
