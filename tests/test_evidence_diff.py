"""اختبارات محرك مقارنة الأدلة — Evidence Diff (المرحلة الثالثة).

يغطي:
- نقطة نهاية جديدة
- نقطة نهاية محذوفة
- استجابة تغيّر محتواها
- سجل error لا يُمثّل ملاحظة صالحة
- لقطتان متطابقتان
- هويات متعارضة داخل لقطة واحدة
- تطبيع Query Parameters
- معاملة الـ unchanged
- الأسرار الجديدة
"""
import unittest

from core.analysis.evidence_diff import (
    DiffResult,
    EvidenceDiff,
    _is_valid_observation,
    endpoint_identity,
    _normalize_query,
    _build_snapshot_index,
)


# ------------------------------------------------------------------
# سجلات اختبار مساعدة
# ------------------------------------------------------------------

def _rec(method="GET", url="/api/users", status=200, body="ok", **kwargs):
    return {"method": method, "url": url, "status": status, "body": body, **kwargs}


def _err_rec(url="/api/fail"):
    return {"method": "GET", "url": url, "status": "error", "body": ""}


def _no_status_rec(url="/api/nostatus"):
    return {"method": "GET", "url": url, "body": "content"}


class ValidObservationTests(unittest.TestCase):
    """يتحقق من سلوك _is_valid_observation — ثابت مُسمى."""

    def test_normal_200_is_valid(self):
        self.assertTrue(_is_valid_observation(_rec(status=200)))

    def test_404_is_valid(self):
        self.assertTrue(_is_valid_observation(_rec(status=404)))

    def test_error_string_is_invalid(self):
        self.assertFalse(_is_valid_observation(_err_rec()))

    def test_no_status_is_invalid(self):
        self.assertFalse(_is_valid_observation(_no_status_rec()))

    def test_none_status_is_invalid(self):
        self.assertFalse(_is_valid_observation({"url": "/x", "status": None}))

    def test_empty_status_is_invalid(self):
        self.assertFalse(_is_valid_observation({"url": "/x", "status": ""}))

    def test_failed_status_is_invalid(self):
        self.assertFalse(_is_valid_observation({"url": "/x", "status": "failed"}))

    def test_timeout_status_is_invalid(self):
        self.assertFalse(_is_valid_observation({"url": "/x", "status": "timeout"}))


class EndpointIdentityTests(unittest.TestCase):
    def test_basic_get(self):
        identity = endpoint_identity({"method": "GET", "url": "/api/users"})
        self.assertEqual(identity, "GET:/api/users")

    def test_query_params_normalized(self):
        a = endpoint_identity({"method": "GET", "url": "/api/user?id=5"})
        b = endpoint_identity({"method": "GET", "url": "/api/user?id=9"})
        self.assertEqual(a, b)
        self.assertIn("id=", a)
        self.assertNotIn("5", a)
        self.assertNotIn("9", a)

    def test_different_paths_give_different_identities(self):
        a = endpoint_identity({"method": "GET", "url": "/api/users"})
        b = endpoint_identity({"method": "GET", "url": "/api/posts"})
        self.assertNotEqual(a, b)

    def test_different_methods_give_different_identities(self):
        a = endpoint_identity({"method": "GET", "url": "/api/x"})
        b = endpoint_identity({"method": "POST", "url": "/api/x"})
        self.assertNotEqual(a, b)

    def test_numeric_path_segment_normalized(self):
        a = endpoint_identity({"method": "GET", "url": "/api/users/123"})
        b = endpoint_identity({"method": "GET", "url": "/api/users/456"})
        self.assertEqual(a, b)

    def test_uuid_path_segment_normalized(self):
        a = endpoint_identity(
            {"method": "GET", "url": "/api/items/550e8400-e29b-41d4-a716-446655440000"}
        )
        b = endpoint_identity(
            {"method": "GET", "url": "/api/items/6ba7b810-9dad-11d1-80b4-00c04fd430c8"}
        )
        self.assertEqual(a, b)

    def test_query_param_names_preserved(self):
        identity = endpoint_identity({"method": "GET", "url": "/search?q=test&page=2"})
        self.assertIn("q=", identity)
        self.assertIn("page=", identity)
        self.assertNotIn("test", identity)
        self.assertNotIn("=2", identity)

    def test_location_field_used_as_fallback(self):
        identity = endpoint_identity({"method": "POST", "location": "/api/submit"})
        self.assertIn("/api/submit", identity)


class NormalizeQueryTests(unittest.TestCase):
    def test_empty_query(self):
        self.assertEqual(_normalize_query(""), "")

    def test_single_param(self):
        result = _normalize_query("id=5")
        self.assertIn("id=", result)
        self.assertNotIn("5", result)

    def test_multiple_params_sorted(self):
        a = _normalize_query("b=2&a=1")
        b = _normalize_query("a=1&b=2")
        self.assertEqual(a, b)


class DiffRecordsTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # نقطة نهاية جديدة
    # ------------------------------------------------------------------

    def test_new_endpoint_detected(self):
        a = [_rec(url="/api/users", status=200)]
        b = [_rec(url="/api/users", status=200), _rec(url="/api/admin", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        identities = {e["identity"] for e in result.new_endpoints}
        self.assertTrue(any("admin" in i for i in identities))

    def test_no_new_endpoints_when_same(self):
        a = [_rec(url="/api/users", status=200)]
        b = [_rec(url="/api/users", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(result.new_endpoints, [])

    # ------------------------------------------------------------------
    # نقطة نهاية محذوفة
    # ------------------------------------------------------------------

    def test_removed_endpoint_detected(self):
        a = [_rec(url="/api/users", status=200), _rec(url="/api/old", status=200)]
        b = [_rec(url="/api/users", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        identities = {e["identity"] for e in result.removed_endpoints}
        self.assertTrue(any("old" in i for i in identities))

    def test_no_removed_endpoints_when_same(self):
        a = [_rec(url="/api/x", status=200)]
        b = [_rec(url="/api/x", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(result.removed_endpoints, [])

    # ------------------------------------------------------------------
    # استجابة تغيّرت
    # ------------------------------------------------------------------

    def test_changed_response_detected(self):
        a = [_rec(url="/api/data", status=200, body='{"key": "value_a"}')]
        b = [_rec(url="/api/data", status=200, body='{"key": "value_b"}')]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(len(result.changed_responses), 1)
        self.assertIn("before", result.changed_responses[0])
        self.assertIn("after", result.changed_responses[0])

    def test_unchanged_count_increments(self):
        a = [_rec(url="/api/x", status=200, body="same")]
        b = [_rec(url="/api/x", status=200, body="same")]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(result.unchanged_count, 1)
        self.assertEqual(result.changed_responses, [])

    def test_status_change_detected(self):
        a = [_rec(url="/api/secure", status=401)]
        b = [_rec(url="/api/secure", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(len(result.changed_responses), 1)

    # ------------------------------------------------------------------
    # سجل error — لا يُمثّل ملاحظة صالحة
    # ------------------------------------------------------------------

    def test_error_record_not_treated_as_observation(self):
        """السجل بحالة error لا يُعامَل كملاحظة صالحة — لا استجابة فارغة ولا تغيير."""
        a = [_rec(url="/api/ok", status=200)]
        b = [_rec(url="/api/ok", status=200), _err_rec(url="/api/fail")]
        result = EvidenceDiff.diff_records(a, b)
        # السجل الخاطئ لا يظهر كنقطة نهاية جديدة
        self.assertFalse(any("fail" in e["identity"] for e in result.new_endpoints))

    def test_error_record_in_a_does_not_appear_as_removed(self):
        a = [_err_rec(url="/api/fail"), _rec(url="/api/ok", status=200)]
        b = [_rec(url="/api/ok", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        self.assertFalse(any("fail" in e["identity"] for e in result.removed_endpoints))

    def test_no_status_record_not_treated_as_observation(self):
        a = [_rec(url="/api/ok", status=200)]
        b = [_rec(url="/api/ok", status=200), _no_status_rec("/api/ghost")]
        result = EvidenceDiff.diff_records(a, b)
        self.assertFalse(any("ghost" in e["identity"] for e in result.new_endpoints))

    # ------------------------------------------------------------------
    # لقطتان متطابقتان
    # ------------------------------------------------------------------

    def test_identical_snapshots_no_changes(self):
        records = [
            _rec(url="/api/a", status=200),
            _rec(url="/api/b", status=404),
        ]
        result = EvidenceDiff.diff_records(records, records)
        self.assertFalse(result.has_changes)
        self.assertEqual(result.unchanged_count, 2)

    def test_same_snapshot_id_returns_empty(self):
        import tempfile
        from pathlib import Path
        from storage import Database

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "nubl.sqlite3")
            differ = EvidenceDiff(db)
            result = differ.diff(1, 1)
            self.assertFalse(result.has_changes)

    # ------------------------------------------------------------------
    # هويات متعارضة
    # ------------------------------------------------------------------

    def test_conflicting_identities_go_to_ambiguous(self):
        """هويتان متطابقتان ببيانات مختلفة → ambiguous_identities."""
        a = [
            _rec(url="/api/x", status=200, body="response_1"),
            _rec(url="/api/x", status=200, body="response_2"),  # نفس الهوية، محتوى مختلف
        ]
        b = [_rec(url="/api/y", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        self.assertTrue(len(result.ambiguous_identities) > 0)
        # الهوية المتعارضة لا تظهر كمحذوفة
        ambiguous_ids = {item["identity"] for item in result.ambiguous_identities}
        removed_ids = {item["identity"] for item in result.removed_endpoints}
        self.assertFalse(ambiguous_ids & removed_ids)

    def test_conflicting_identities_preserve_both_fingerprints(self):
        a = [
            _rec(url="/api/conf", status=200, body="A"),
            _rec(url="/api/conf", status=200, body="B"),
        ]
        result = EvidenceDiff.diff_records(a, [])
        if result.ambiguous_identities:
            item = result.ambiguous_identities[0]
            self.assertGreaterEqual(len(item["fingerprints"]), 2)

    def test_duplicate_identical_records_not_ambiguous(self):
        """نفس السجل مكرراً لا يُعتبر تعارضاً."""
        a = [
            _rec(url="/api/dup", status=200, body="same"),
            _rec(url="/api/dup", status=200, body="same"),
        ]
        b = [_rec(url="/api/dup", status=200, body="same")]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(result.ambiguous_identities, [])

    # ------------------------------------------------------------------
    # الأسرار الجديدة
    # ------------------------------------------------------------------

    def test_new_secret_detected(self):
        import hashlib
        fp_b = hashlib.sha256(b"new_secret").hexdigest()
        a: list[dict] = []
        b = [{
            "method": "GET", "url": "/api/x", "status": 200,
            "category": "secret", "fingerprint": fp_b, "location": "/api/x",
        }]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(len(result.new_secrets), 1)
        self.assertEqual(result.new_secrets[0]["fingerprint"], fp_b)

    def test_existing_secret_not_in_new_secrets(self):
        import hashlib
        fp = hashlib.sha256(b"old_secret").hexdigest()
        secret_rec = {
            "method": "GET", "url": "/api/x", "status": 200,
            "category": "secret", "fingerprint": fp, "location": "/api/x",
        }
        a = [secret_rec]
        b = [secret_rec]
        result = EvidenceDiff.diff_records(a, b)
        self.assertEqual(result.new_secrets, [])

    # ------------------------------------------------------------------
    # DiffResult.has_changes
    # ------------------------------------------------------------------

    def test_has_changes_true_when_new_endpoint(self):
        a: list[dict] = []
        b = [_rec(url="/api/new", status=200)]
        result = EvidenceDiff.diff_records(a, b)
        self.assertTrue(result.has_changes)

    def test_has_changes_false_when_identical(self):
        records = [_rec(url="/api/x", status=200)]
        result = EvidenceDiff.diff_records(records, records)
        self.assertFalse(result.has_changes)

    def test_to_dict_has_all_fields(self):
        result = EvidenceDiff.diff_records([], [])
        d = result.to_dict()
        for key in [
            "new_endpoints", "removed_endpoints", "changed_responses",
            "new_secrets", "new_sourcemap_files", "unchanged_count",
            "ambiguous_identities", "snapshot_a_id", "snapshot_b_id",
        ]:
            self.assertIn(key, d)

    # ------------------------------------------------------------------
    # Query parameters لا تتسبب في هويات مختلفة
    # ------------------------------------------------------------------

    def test_same_path_diff_query_values_same_identity(self):
        a = [_rec(url="/api/item?id=100", status=200, body="item_a")]
        b = [_rec(url="/api/item?id=200", status=200, body="item_b")]
        result = EvidenceDiff.diff_records(a, b)
        # نفس الهوية — يظهر كتغيير في الاستجابة لا نقطة نهاية جديدة
        self.assertEqual(result.new_endpoints, [])
        self.assertEqual(result.removed_endpoints, [])
        self.assertEqual(len(result.changed_responses), 1)


if __name__ == "__main__":
    unittest.main()
