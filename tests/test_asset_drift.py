"""اختبارات كاشف انحراف الأصول — Asset Drift (المرحلة السادسة).

يغطي اختباراً مستقلاً لكل نوع تغيير:
- تحول auth_required → public
- اختفاء ترويسة أمنية
- تحول Content-Type من JSON إلى HTML
- ارتفاع فئة الحجم
- ظهور نمط Debug
- تغيرات طبيعية داخل الفئة لا تُنتج إنذاراً
"""
import unittest

from core.analysis.asset_drift import (
    AssetDriftDetector,
    BehaviorFingerprint,
    SecurityDrift,
    compute_fingerprint,
    _size_bucket,
    _content_type_family,
    _has_debug_patterns,
    _auth_state,
)


def _fp(
    identity="GET:/api/x",
    status_class="2xx",
    headers=None,
    auth="public",
    size="1-10KB",
    ct="json",
    debug=False,
) -> BehaviorFingerprint:
    return BehaviorFingerprint(
        endpoint_identity=identity,
        status_class=status_class,
        security_headers_present=headers or [],
        auth_state=auth,
        size_bucket=size,
        content_type_family=ct,
        debug_patterns_present=debug,
    )


class SizeBucketTests(unittest.TestCase):
    def test_less_than_1kb(self):
        self.assertEqual(_size_bucket(500), "<1KB")

    def test_1_to_10kb(self):
        self.assertEqual(_size_bucket(5 * 1024), "1-10KB")

    def test_10_to_100kb(self):
        self.assertEqual(_size_bucket(50 * 1024), "10-100KB")

    def test_more_than_100kb(self):
        self.assertEqual(_size_bucket(200 * 1024), ">100KB")

    def test_none_is_unknown(self):
        self.assertEqual(_size_bucket(None), "unknown")

    def test_zero_is_less_than_1kb(self):
        self.assertEqual(_size_bucket(0), "<1KB")


class ContentTypeFamilyTests(unittest.TestCase):
    def test_json(self):
        self.assertEqual(_content_type_family("application/json; charset=utf-8"), "json")

    def test_html(self):
        self.assertEqual(_content_type_family("text/html"), "html")

    def test_xml(self):
        self.assertEqual(_content_type_family("application/xml"), "xml")

    def test_text(self):
        self.assertEqual(_content_type_family("text/plain"), "text")

    def test_binary(self):
        self.assertEqual(_content_type_family("application/octet-stream"), "binary")

    def test_other(self):
        self.assertEqual(_content_type_family("application/unknown"), "other")


class AuthStateTests(unittest.TestCase):
    def test_401_is_auth_required(self):
        self.assertEqual(_auth_state({"status": 401}), "auth_required")

    def test_403_is_auth_required(self):
        self.assertEqual(_auth_state({"status": "403"}), "auth_required")

    def test_200_is_public(self):
        self.assertEqual(_auth_state({"status": 200}), "public")

    def test_www_authenticate_header_is_auth_required(self):
        self.assertEqual(
            _auth_state({"status": 200, "headers": {"WWW-Authenticate": "Basic"}}),
            "auth_required",
        )

    def test_unknown_status_is_unknown(self):
        self.assertEqual(_auth_state({"status": 302}), "unknown")


class DebugPatternTests(unittest.TestCase):
    def test_stack_trace_detected(self):
        self.assertTrue(_has_debug_patterns("Error: stack trace at line 42"))

    def test_traceback_detected(self):
        self.assertTrue(_has_debug_patterns("Traceback (most recent call last):"))

    def test_sql_error_detected(self):
        self.assertTrue(_has_debug_patterns("SQLSTATE[42000]: Syntax error"))

    def test_debug_path_detected(self):
        self.assertTrue(_has_debug_patterns("Visit /debug/ to see more info"))

    def test_clean_response_not_detected(self):
        self.assertFalse(_has_debug_patterns('{"users": [1, 2, 3]}'))

    def test_exception_in_detected(self):
        self.assertTrue(_has_debug_patterns("Exception in thread main"))


class DriftDetectionTests(unittest.TestCase):
    def setUp(self):
        self.detector = AssetDriftDetector()

    # ------------------------------------------------------------------
    # 1. تحول auth_required → public
    # ------------------------------------------------------------------

    def test_auth_removed_detected(self):
        a = [_fp(auth="auth_required")]
        b = [_fp(auth="public")]
        drifts = self.detector.detect(a, b)
        types = {d.drift_type for d in drifts}
        self.assertIn("auth_removed", types)

    def test_auth_becomes_required_not_detected(self):
        """تحول public → auth_required لا يُنتج إنذاراً (تحسّن أمني)."""
        a = [_fp(auth="public")]
        b = [_fp(auth="auth_required")]
        drifts = self.detector.detect(a, b)
        types = {d.drift_type for d in drifts}
        self.assertNotIn("auth_removed", types)

    def test_auth_unchanged_no_drift(self):
        a = [_fp(auth="auth_required")]
        b = [_fp(auth="auth_required")]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "auth_removed"]
        self.assertEqual(drifts, [])

    # ------------------------------------------------------------------
    # 2. اختفاء ترويسة أمنية
    # ------------------------------------------------------------------

    def test_security_header_removed_detected(self):
        a = [_fp(headers=["CSP", "HSTS"])]
        b = [_fp(headers=["HSTS"])]
        drifts = self.detector.detect(a, b)
        types = {d.drift_type for d in drifts}
        self.assertIn("security_header_removed", types)
        # التفاصيل
        drift = next(d for d in drifts if d.drift_type == "security_header_removed")
        self.assertIn("CSP", drift.description)

    def test_security_header_added_no_drift(self):
        """إضافة ترويسة أمنية لا تُنتج إنذاراً (تحسّن)."""
        a = [_fp(headers=["HSTS"])]
        b = [_fp(headers=["HSTS", "CSP"])]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "security_header_removed"]
        self.assertEqual(drifts, [])

    def test_same_headers_no_drift(self):
        a = [_fp(headers=["CSP", "HSTS"])]
        b = [_fp(headers=["CSP", "HSTS"])]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "security_header_removed"]
        self.assertEqual(drifts, [])

    # ------------------------------------------------------------------
    # 3. تحول Content-Type من JSON إلى HTML
    # ------------------------------------------------------------------

    def test_json_to_html_detected(self):
        a = [_fp(ct="json")]
        b = [_fp(ct="html")]
        drifts = self.detector.detect(a, b)
        types = {d.drift_type for d in drifts}
        self.assertIn("content_type_changed", types)

    def test_html_to_json_no_drift(self):
        """تحول HTML → JSON لا يُنتج إنذاراً."""
        a = [_fp(ct="html")]
        b = [_fp(ct="json")]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "content_type_changed"]
        self.assertEqual(drifts, [])

    def test_json_to_text_no_drift(self):
        """تحول JSON → text لا يُنتج إنذاراً content_type_changed."""
        a = [_fp(ct="json")]
        b = [_fp(ct="text")]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "content_type_changed"]
        self.assertEqual(drifts, [])

    # ------------------------------------------------------------------
    # 4. ارتفاع فئة الحجم
    # ------------------------------------------------------------------

    def test_size_increase_detected(self):
        a = [_fp(size="<1KB")]
        b = [_fp(size="10-100KB")]
        drifts = self.detector.detect(a, b)
        types = {d.drift_type for d in drifts}
        self.assertIn("response_size_increased", types)

    def test_size_decrease_no_drift(self):
        a = [_fp(size=">100KB")]
        b = [_fp(size="1-10KB")]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "response_size_increased"]
        self.assertEqual(drifts, [])

    def test_size_same_no_drift(self):
        a = [_fp(size="1-10KB")]
        b = [_fp(size="1-10KB")]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "response_size_increased"]
        self.assertEqual(drifts, [])

    def test_adjacent_size_increase_detected(self):
        """ارتفاع بفئة واحدة يُكتشف."""
        a = [_fp(size="1-10KB")]
        b = [_fp(size="10-100KB")]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "response_size_increased"]
        self.assertEqual(len(drifts), 1)

    # ------------------------------------------------------------------
    # 5. ظهور نمط Debug
    # ------------------------------------------------------------------

    def test_debug_appeared_detected(self):
        a = [_fp(debug=False)]
        b = [_fp(debug=True)]
        drifts = self.detector.detect(a, b)
        types = {d.drift_type for d in drifts}
        self.assertIn("debug_pattern_appeared", types)

    def test_debug_removed_no_drift(self):
        """اختفاء Debug لا يُنتج إنذاراً."""
        a = [_fp(debug=True)]
        b = [_fp(debug=False)]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "debug_pattern_appeared"]
        self.assertEqual(drifts, [])

    def test_debug_unchanged_no_drift(self):
        a = [_fp(debug=False)]
        b = [_fp(debug=False)]
        drifts = [d for d in self.detector.detect(a, b) if d.drift_type == "debug_pattern_appeared"]
        self.assertEqual(drifts, [])

    # ------------------------------------------------------------------
    # الانحرافات تحتوي confidence_reasons
    # ------------------------------------------------------------------

    def test_all_drifts_have_confidence_reasons(self):
        a = [_fp(auth="auth_required", headers=["CSP"], ct="json", debug=False, size="<1KB")]
        b = [_fp(auth="public", headers=[], ct="html", debug=True, size=">100KB")]
        drifts = self.detector.detect(a, b)
        self.assertGreater(len(drifts), 0)
        for drift in drifts:
            self.assertGreater(len(drift.confidence_reasons), 0)
            for reason in drift.confidence_reasons:
                self.assertIn("taxonomy", reason)
                self.assertIn("text", reason)

    def test_drift_to_dict_has_required_fields(self):
        drift = SecurityDrift(
            endpoint_identity="GET:/api/x",
            drift_type="auth_removed",
            description="Auth removed",
            before="auth_required",
            after="public",
            confidence_reasons=[{"taxonomy": "control_diff", "text": "test"}],
        )
        pf = drift.to_pending_finding(program_id=1)
        self.assertEqual(pf["status"], "pending")
        self.assertTrue(pf["is_candidate"])
        self.assertIn("confidence_reasons", pf)
        self.assertIn("مراجعة بشرية", pf["note"])

    # ------------------------------------------------------------------
    # نقطة نهاية جديدة لا تُنتج drift
    # ------------------------------------------------------------------

    def test_new_endpoint_not_in_drift(self):
        """نقطة نهاية جديدة في B لا توجد في A لا تُنتج drift."""
        a: list[BehaviorFingerprint] = []
        b = [_fp(identity="GET:/api/new")]
        drifts = self.detector.detect(a, b)
        self.assertEqual(drifts, [])

    # ------------------------------------------------------------------
    # compute_fingerprints
    # ------------------------------------------------------------------

    def test_compute_fingerprints_from_records(self):
        records = [
            {"method": "GET", "url": "/api/x", "status": 200, "body": "{}",
             "headers": {"Content-Type": "application/json"}},
            {"method": "GET", "url": "/api/x", "status": 401, "body": ""},  # تكرار
            {"method": "POST", "url": "/api/y", "status": 200, "body": "ok"},
        ]
        fps = self.detector.compute_fingerprints(records)
        # السجل المكرر لا يظهر
        identities = {fp.endpoint_identity for fp in fps}
        self.assertEqual(len(fps), len(identities))

    def test_error_records_excluded(self):
        records = [
            {"method": "GET", "url": "/api/fail", "status": "error"},
        ]
        fps = self.detector.compute_fingerprints(records)
        self.assertEqual(fps, [])


if __name__ == "__main__":
    unittest.main()
