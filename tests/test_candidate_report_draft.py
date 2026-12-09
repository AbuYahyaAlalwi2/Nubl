from __future__ import annotations

import hashlib
import inspect
import unittest

from nubl.core.candidate_report_draft import (
    MAX_DRAFT_CHARS,
    MAX_SCRUB_INPUT_CHARS,
    CandidateReportDraft,
    DraftError,
    build_candidate_report_draft,
)


class CandidateReportDraftTests(unittest.TestCase):
    def setUp(self) -> None:
        self.digest = hashlib.sha256(b"fixture").hexdigest()

    def test_builds_bounded_unconfirmed_draft_from_user_and_candidate(self) -> None:
        draft = build_candidate_report_draft(
            {
                "title": "Reflected input",
                "summary": "Observed in a local fixture",
                "impact": "Potential account impact",
                "steps": ["Open fixture", "Submit marker"],
                "expected": "Input is encoded",
                "actual": "Marker is reflected",
                "scope": "example.test",
            },
            {
                "id": "result-1",
                "status": "confirmed",
                "confirmed": True,
                "title": "hostile candidate title",
                "detail": "hostile candidate detail",
                "rule_id": "local.text_marker",
                "evidence_ids": ["ev-1"],
                "evidence_hashes": [self.digest],
            },
        )
        self.assertIsInstance(draft, CandidateReportDraft)
        self.assertEqual(draft.status, "unconfirmed_candidate_draft")
        self.assertFalse(draft.submitted)
        self.assertFalse(draft.redaction_guaranteed)
        self.assertIn("Reflected input", draft.markdown)
        self.assertIn("result-1", draft.markdown)
        self.assertIn(self.digest, draft.markdown)
        self.assertIn("unconfirmed_candidate_draft", draft.markdown)
        self.assertIn("لم تُثبت ثغرة", draft.markdown)
        self.assertNotIn("hostile candidate title", draft.markdown)
        self.assertIn("- Status: `unconfirmed_candidate_draft`", draft.markdown)
        self.assertLessEqual(len(draft.markdown), MAX_DRAFT_CHARS)

    def test_candidate_only_input_uses_suggestions_without_copying_payload(self) -> None:
        draft = build_candidate_report_draft(
            candidate={
                "title": "Candidate title",
                "detail": "Candidate detail",
                "payload": "PRIVATE PAYLOAD MUST NOT APPEAR",
                "evidence": [{"id": "ev-1", "sha256": self.digest, "file_path": "/secret/file"}],
            }
        )
        self.assertIn("Candidate title", draft.markdown)
        self.assertIn("Candidate detail", draft.markdown)
        self.assertNotIn("PRIVATE PAYLOAD", draft.markdown)
        self.assertNotIn("/secret/file", draft.markdown)

    def test_scope_only_text_is_a_sufficient_user_input(self) -> None:
        draft = build_candidate_report_draft({"scope": "example.test"})
        self.assertIn("## Scope / target", draft.markdown)
        self.assertIn("example.test", draft.markdown.replace("\\", ""))

    def test_scope_only_list_is_a_sufficient_user_input(self) -> None:
        draft = build_candidate_report_draft({"scope": ["example.test", "api.example.test"]})
        unescaped = draft.markdown.replace("\\", "")
        self.assertIn("1. example.test", unescaped)
        self.assertIn("2. api.example.test", unescaped)

    def test_empty_scope_does_not_make_empty_input_valid(self) -> None:
        for scope in ("", "   \t", [], (), [""], [None], ["   \t"]):
            with self.subTest(scope=scope), self.assertRaises(DraftError):
                build_candidate_report_draft({"scope": scope})

    def test_semantically_empty_fields_do_not_satisfy_input(self) -> None:
        for field in ("title", "summary", "impact", "steps", "expected", "actual", "scope"):
            with self.subTest(field=field), self.assertRaises(DraftError):
                build_candidate_report_draft({field: " \t\n "})

    def test_list_and_tuple_subclasses_are_rejected_in_fields_and_references(self) -> None:
        class ListSubclass(list):
            pass

        class TupleSubclass(tuple):
            pass

        cases = (
            {"scope": ListSubclass(["example.test"])},
            {"steps": TupleSubclass(("step",))},
            {"impact": ListSubclass(["impact"])},
        )
        for user in cases:
            with self.subTest(user=user), self.assertRaises(DraftError):
                build_candidate_report_draft(user)
        for evidence in (ListSubclass([{"id": "ev-1", "sha256": self.digest}]), TupleSubclass(({"id": "ev-1", "sha256": self.digest},))):
            with self.subTest(evidence=evidence), self.assertRaises(DraftError):
                build_candidate_report_draft(candidate={"title": "x", "evidence": evidence})

    def test_malformed_known_field_types_are_rejected(self) -> None:
        for user in ({"title": 0}, {"summary": object()}, {"scope": {"value": "x"}}, {"steps": [None]}):
            with self.subTest(user=user), self.assertRaises(DraftError):
                build_candidate_report_draft(user)

    def test_markdown_and_control_injection_are_neutralized_or_rejected(self) -> None:
        draft = build_candidate_report_draft({"title": "x`\n## injected\n[link](https://evil.test)"})
        self.assertNotIn("\n## injected", draft.markdown)
        self.assertNotIn("[link]", draft.markdown)
        self.assertIn("\\`", draft.markdown)
        with self.assertRaises(DraftError):
            build_candidate_report_draft({"title": "bad\x00value"})

    def test_common_secrets_are_best_effort_redacted(self) -> None:
        draft = build_candidate_report_draft({
            "summary": "Authorization: Bearer abc123 token=secret password: hunter2 https://u:p@example.test",
        })
        for secret in ("abc123", "secret", "hunter2", "u:p@"):
            self.assertNotIn(secret, draft.markdown)
        self.assertIn(r"\[REDACTED\]", draft.markdown)
        self.assertIn("التنقيح محافظ وأفضل جهد فقط", draft.markdown)

    def test_oversized_input_is_rejected_before_scrubbing_without_leak(self) -> None:
        secret = "OVERSIZED_SECRET"
        with self.assertRaises(DraftError) as context:
            build_candidate_report_draft({"summary": "x" * MAX_SCRUB_INPUT_CHARS + secret})
        self.assertNotIn(secret, str(context.exception))

    def test_cookie_headers_are_redacted_through_end_of_field(self) -> None:
        draft = build_candidate_report_draft({
            "summary": "Cookie: sid=SECRET1; prefs=SECRET2\nSet-Cookie: auth=SECRET3; x=SECRET4",
        })
        for secret in ("SECRET1", "SECRET2", "SECRET3", "SECRET4"):
            self.assertNotIn(secret, draft.markdown)
        self.assertGreaterEqual(draft.markdown.count(r"\[REDACTED\]"), 2)

    def test_quoted_json_secret_keys_and_values_are_redacted(self) -> None:
        draft = build_candidate_report_draft({
            "summary": (
                '{"cookie": "JSONSECRET", "Set-Cookie": "AUTHSECRET", '
                "'token': 'SINGLESECRET', password: \"DOUBLESECRET\"}"
            ),
        })
        for secret in ("JSONSECRET", "AUTHSECRET", "SINGLESECRET", "DOUBLESECRET"):
            self.assertNotIn(secret, draft.markdown)
        self.assertGreaterEqual(draft.markdown.count(r"\[REDACTED\]"), 4)

    def test_many_mixed_assignments_are_scrubbed_before_repeated_truncation(self) -> None:
        secrets = [f"SECRET_{index:04d}" for index in range(40)]
        summary = " ".join(
            f'{{"cookie": "{secret}"}} token={secret} Set-Cookie: {secret}'
            for secret in secrets
        )
        draft = build_candidate_report_draft({"summary": summary})
        for secret in secrets:
            self.assertNotIn(secret, draft.markdown)
        self.assertLessEqual(len(draft.markdown), MAX_DRAFT_CHARS)

    def test_structured_cookie_and_header_collections_are_rejected_fail_closed(self) -> None:
        review_inputs = (
            '{"cookies":[{"name":"sid","value":"COOKIE_LIST_SECRET"}]}',
            '{"headers":[{"name":"Cookie","value":"HEADER_COOKIE_SECRET"}]}',
            '{"headers":[{"name":"X-Api-Key","value":"HEADER_KEY_SECRET"}]}',
            r'{\"cookie\":\"ESCAPED_JSON_SECRET\"}',
            'cookies=["PLURAL_SECRET_1", "PLURAL_SECRET_2"]',
            'Authorization: Bearer SECOND_SECRET\nX-Api-Key: SECOND_SECRET\nCookie: sid=SECOND_SECRET',
        )
        for suspicious in review_inputs:
            with self.subTest(suspicious=suspicious), self.assertRaises(DraftError):
                build_candidate_report_draft({"summary": suspicious})

    def test_structured_secret_rejection_does_not_render_input_or_fixed_point_braces(self) -> None:
        suspicious = '{{"cookies":[{{"name":"sid","value":"COOKIE_LIST_SECRET"}}]}}'
        with self.assertRaises(DraftError) as context:
            build_candidate_report_draft({"title": "safe", "summary": suspicious})
        self.assertNotIn("COOKIE_LIST_SECRET", str(context.exception))

    def test_nested_headers_object_is_rejected_without_secret_leak(self) -> None:
        suspicious = '{"outer":{"headers":{"X-Api-Key":"NESTEDSECRET"}}}'
        with self.assertRaises(DraftError) as context:
            build_candidate_report_draft({"summary": suspicious})
        self.assertNotIn("NESTEDSECRET", str(context.exception))

    def test_double_escaped_json_is_rejected_without_secret_leak(self) -> None:
        suspicious = r'{\\"headers\\":{\\"X-Api-Key\\":\\"DOUBLEESCAPEDSECRET\\"}}'
        with self.assertRaises(DraftError) as context:
            build_candidate_report_draft({"summary": suspicious})
        self.assertNotIn("DOUBLEESCAPEDSECRET", str(context.exception))

    def test_unicode_escaped_secret_key_is_rejected_without_secret_leak(self) -> None:
        suspicious = r"x-\u0061pi-key: UNICODESECRET"
        with self.assertRaises(DraftError) as context:
            build_candidate_report_draft({"summary": suspicious})
        self.assertNotIn("UNICODESECRET", str(context.exception))

    def test_equals_secret_assignment_is_redacted_before_markdown_escaping(self) -> None:
        draft = build_candidate_report_draft({"summary": "X-Api-Key=EQUALSSECRET"})
        unescaped_markdown = draft.markdown.replace("\\", "")
        self.assertNotIn("EQUALSSECRET", unescaped_markdown)

    def test_parallel_evidence_fields_are_explicitly_validated(self) -> None:
        invalid_candidates = (
            {"title": "x", "evidence_ids": ["ev-1"]},
            {"title": "x", "evidence_hashes": [self.digest]},
            {"title": "x", "evidence_ids": ("ev-1",), "evidence_hashes": [self.digest]},
            {"title": "x", "evidence_ids": ["ev-1"], "evidence_hashes": []},
        )
        for candidate in invalid_candidates:
            with self.subTest(candidate=candidate), self.assertRaises(DraftError):
                build_candidate_report_draft(candidate=candidate)

    def test_evidence_and_parallel_references_cannot_be_combined_even_when_equal(self) -> None:
        evidence = [{"id": "ev-1", "sha256": self.digest}]
        for parallel in (
            {"evidence_ids": ["ev-1"], "evidence_hashes": [self.digest]},
            {"evidence_ids": ["ev-2"], "evidence_hashes": [self.digest]},
        ):
            candidate = {"title": "x", "evidence": evidence, **parallel}
            with self.subTest(candidate=candidate), self.assertRaises(DraftError):
                build_candidate_report_draft(candidate=candidate)

    def test_only_absent_parallel_evidence_fields_are_accepted(self) -> None:
        draft = build_candidate_report_draft({"title": "x"})
        self.assertIn("لا توجد مراجع أدلة", draft.markdown)

    def test_mapping_contract_rejects_dict_subclasses(self) -> None:
        class HostileDict(dict):
            def get(self, key, default=None):
                raise AssertionError("dict subclass methods must not be invoked")

        with self.assertRaises(DraftError):
            build_candidate_report_draft(HostileDict(title="x"))  # type: ignore[arg-type]
        with self.assertRaises(DraftError):
            build_candidate_report_draft(candidate=HostileDict(title="x"))  # type: ignore[arg-type]

    def test_invalid_references_and_limits_fail_closed(self) -> None:
        with self.assertRaises(DraftError):
            build_candidate_report_draft(candidate={"title": "x", "evidence": [{"id": "../escape", "sha256": self.digest}]})
        with self.assertRaises(DraftError):
            build_candidate_report_draft(candidate={"title": "x", "evidence": [{"id": "ev-1", "sha256": "bad"}]})
        with self.assertRaises(DraftError):
            build_candidate_report_draft(candidate={"title": "x", "evidence": [{"id": "ev-1", "sha256": self.digest}] * 51})
        with self.assertRaises(DraftError):
            build_candidate_report_draft({"title": "x", "steps": ["x"] * 21})

    def test_unknown_objects_are_not_inspected_and_empty_input_rejected(self) -> None:
        class Hostile:
            @property
            def title(self):
                raise AssertionError("arbitrary property must not be read")

        with self.assertRaises(DraftError):
            build_candidate_report_draft(Hostile())  # type: ignore[arg-type]
        with self.assertRaises(DraftError):
            build_candidate_report_draft()

    def test_no_files_network_shell_or_database_dependencies(self) -> None:
        source = inspect.getsource(__import__("nubl.core.candidate_report_draft", fromlist=["*"]))
        for forbidden in ("open(", "Path(", "socket", "requests", "subprocess", "os.system", "sqlite"):
            self.assertNotIn(forbidden, source)

    def test_user_supplied_report_id_is_validated(self) -> None:
        with self.assertRaises(DraftError):
            build_candidate_report_draft({"report_id": "bad`\n- injection", "title": "x"})


if __name__ == "__main__":
    unittest.main()
