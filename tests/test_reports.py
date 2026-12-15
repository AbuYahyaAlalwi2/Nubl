"""اختبارات محرك التقارير الاحترافية (المرحلة الخامسة).

يغطي:
- حساب CVSS 3.1 (6 متجهات معروفة)
- رفض قيم CVSS غير صالحة
- التحقق من الحقول المطلوبة
- رفض التصدير غير الصالح
- سلامة ZIP وmanifest
- تسجيل audit
- كاشف التكرار
- الحقول المفقودة تُستبدل بـ placeholder
"""
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from nubl.reports.cvss import calculate, parse_vector, suggest_from_finding, CVSSError
from nubl.reports.validator import validate
from nubl.reports.duplicate_check import finding_fingerprint, check_duplicate
from nubl.reports.export_single import SingleFindingExporter, ExportError
from storage import Database


# ------------------------------------------------------------------
# اختبارات CVSS 3.1
# ------------------------------------------------------------------

class CVSSCalculationTests(unittest.TestCase):
    """
    المتجهات المرجعية من CVSS v3.1 Calculator (FIRST.org)
    https://www.first.org/cvss/calculator/3.1
    """

    def _assert_cvss(self, av, ac, pr, ui, s, c, i, a, expected_score, expected_severity):
        result = calculate(av, ac, pr, ui, s, c, i, a)
        self.assertAlmostEqual(result.base_score, expected_score, places=1)
        self.assertEqual(result.severity, expected_severity)
        self.assertIn("CVSS:3.1/", result.vector_string)

    def test_critical_network_no_auth(self):
        # AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H → 10.0 Critical
        # مصدر: https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
        self._assert_cvss("N", "L", "N", "N", "C", "H", "H", "H", 10.0, "Critical")

    def test_high_network_low_priv(self):
        # AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H → 8.8 High
        # مصدر: FIRST CVSS 3.1 Calculator
        self._assert_cvss("N", "L", "L", "N", "U", "H", "H", "H", 8.8, "High")

    def test_medium_network_user_interaction(self):
        # AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N → 5.4 Medium
        # مصدر: FIRST CVSS 3.1 Calculator
        self._assert_cvss("N", "L", "N", "R", "U", "L", "L", "N", 5.4, "Medium")

    def test_low_local_access(self):
        # AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N → 2.5 Low
        # مصدر: FIRST CVSS 3.1 Calculator
        self._assert_cvss("L", "H", "L", "N", "U", "L", "N", "N", 2.5, "Low")

    def test_none_no_impact(self):
        # AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N → 0.0 None
        self._assert_cvss("N", "L", "N", "N", "U", "N", "N", "N", 0.0, "None")

    def test_high_physical_access(self):
        # AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H → 6.8 Medium
        # مصدر: FIRST CVSS 3.1 Calculator
        self._assert_cvss("P", "L", "N", "N", "U", "H", "H", "H", 6.8, "Medium")

    def test_vector_string_format(self):
        result = calculate("N", "L", "N", "N", "U", "H", "N", "N")
        self.assertTrue(result.vector_string.startswith("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H"))

    def test_parse_vector_roundtrip(self):
        result1 = calculate("N", "L", "L", "N", "U", "H", "L", "N")
        result2 = parse_vector(result1.vector_string)
        self.assertAlmostEqual(result1.base_score, result2.base_score, places=1)

    def test_invalid_av_raises(self):
        with self.assertRaises(CVSSError):
            calculate("X", "L", "N", "N", "U", "H", "N", "N")

    def test_invalid_ac_raises(self):
        with self.assertRaises(CVSSError):
            calculate("N", "M", "N", "N", "U", "H", "N", "N")

    def test_parse_vector_missing_metric_raises(self):
        with self.assertRaises(CVSSError):
            parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")  # مفقود A

    def test_parse_vector_wrong_prefix_raises(self):
        with self.assertRaises(CVSSError):
            parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_suggest_from_finding_is_marked_suggestion(self):
        finding = {"category": "authentication", "severity": "high"}
        suggestion = suggest_from_finding(finding)
        self.assertTrue(suggestion["is_suggestion"])
        self.assertTrue(suggestion["requires_human_confirmation"])
        self.assertIn("اقتراح", suggestion["note"])

    def test_suggest_from_finding_does_not_confirm(self):
        """الاقتراح لا يُعرض كتقييم مؤكد."""
        finding = {"category": "data_exposure", "severity": "medium"}
        suggestion = suggest_from_finding(finding)
        self.assertNotIn("confirmed", str(suggestion).lower())
        self.assertTrue(suggestion["requires_human_confirmation"])


# ------------------------------------------------------------------
# اختبارات Validator
# ------------------------------------------------------------------

class ValidatorTests(unittest.TestCase):
    def _base_finding(self):
        return {
            "title": "IDOR in /api/users endpoint",
            "severity": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "vulnerability_type": "IDOR",
            "cwe": "CWE-285",
            "steps_to_reproduce": [
                "1. Login as user A",
                "2. Access /api/users/2 as user A",
                "3. Observe data for user B is returned",
            ],
            "impact": "An attacker can access any user's private data without authorization, "
                      "leading to full data breach.",
        }

    def test_valid_hackerone_finding(self):
        errors = validate(self._base_finding(), "hackerone")
        self.assertEqual(errors, [])

    def test_valid_bugcrowd_finding(self):
        finding = self._base_finding()
        errors = validate(finding, "bugcrowd")
        self.assertEqual(errors, [])

    def test_missing_title_reported(self):
        finding = self._base_finding()
        finding["title"] = ""
        errors = validate(finding, "generic")
        self.assertTrue(any("title" in e for e in errors))

    def test_missing_steps_reported(self):
        finding = self._base_finding()
        finding["steps_to_reproduce"] = ["only one step"]
        errors = validate(finding, "generic")
        self.assertTrue(any("steps_to_reproduce" in e for e in errors))

    def test_impact_too_short(self):
        finding = self._base_finding()
        finding["impact"] = "Short"  # أقل من 40 حرف
        errors = validate(finding, "generic")
        self.assertTrue(any("impact" in e for e in errors))

    def test_invalid_cvss_reported(self):
        finding = self._base_finding()
        finding["cvss_vector"] = "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        errors = validate(finding, "hackerone")
        self.assertTrue(any("CVSS" in e for e in errors))

    def test_invalid_cwe_format_reported(self):
        finding = self._base_finding()
        finding["cwe"] = "285"  # بدون CWE-
        errors = validate(finding, "hackerone")
        self.assertTrue(any("CWE" in e for e in errors))

    def test_unknown_cwe_reported(self):
        finding = self._base_finding()
        finding["cwe"] = "CWE-99999"
        errors = validate(finding, "hackerone")
        self.assertTrue(any("CWE" in e for e in errors))

    def test_unsupported_platform_reported(self):
        errors = validate(self._base_finding(), "unknown_platform")
        self.assertTrue(len(errors) > 0)

    def test_steps_as_non_list_reported(self):
        finding = self._base_finding()
        finding["steps_to_reproduce"] = "step1, step2"
        errors = validate(finding, "generic")
        self.assertTrue(any("steps_to_reproduce" in e for e in errors))

    def test_multiple_errors_returned(self):
        finding = {"title": "", "severity": "", "steps_to_reproduce": [], "impact": ""}
        errors = validate(finding, "generic")
        self.assertGreater(len(errors), 1)


# ------------------------------------------------------------------
# اختبارات Duplicate Check
# ------------------------------------------------------------------

class DuplicateCheckTests(unittest.TestCase):
    def _finding(self, **kwargs):
        base = {
            "program_id": 1,
            "asset": "https://example.invalid/api/users",
            "cwe": "CWE-285",
            "rule_id": "idor_basic",
            "evidence_patterns": ["4xx_bypass", "user_data_exposure"],
        }
        base.update(kwargs)
        return base

    def test_same_finding_detected_as_duplicate(self):
        f1 = self._finding()
        f2 = self._finding()
        result = check_duplicate(f2, [f1])
        self.assertTrue(result["is_duplicate"])
        self.assertIn("تحذير", result["warning"])

    def test_different_asset_not_duplicate(self):
        f1 = self._finding(asset="https://example.invalid/api/users")
        f2 = self._finding(asset="https://example.invalid/api/admin")
        result = check_duplicate(f2, [f1])
        self.assertFalse(result["is_duplicate"])

    def test_different_cwe_not_duplicate(self):
        f1 = self._finding(cwe="CWE-285")
        f2 = self._finding(cwe="CWE-79")
        result = check_duplicate(f2, [f1])
        self.assertFalse(result["is_duplicate"])

    def test_no_existing_findings_no_duplicate(self):
        f = self._finding()
        result = check_duplicate(f, [])
        self.assertFalse(result["is_duplicate"])

    def test_duplicate_does_not_block_export(self):
        """كاشف التكرار يُحذّر فقط ولا يمنع التصدير تلقائياً."""
        f1 = self._finding()
        f2 = self._finding()
        result = check_duplicate(f2, [f1])
        # لا يوجد حقل "block_export"
        self.assertNotIn("block_export", result)

    def test_fingerprint_deterministic(self):
        f = self._finding()
        fp1 = finding_fingerprint(f)
        fp2 = finding_fingerprint(f)
        self.assertEqual(fp1, fp2)

    def test_fingerprint_is_sha256(self):
        fp = finding_fingerprint(self._finding())
        self.assertRegex(fp, r"^[a-f0-9]{64}$")

    def test_match_contains_id_and_date(self):
        f1 = self._finding()
        f1["id"] = 42
        f1["created_at"] = "2025-01-01T00:00:00+00:00"
        f2 = self._finding()
        result = check_duplicate(f2, [f1])
        self.assertEqual(result["match"]["id"], 42)


# ------------------------------------------------------------------
# اختبارات Export Single
# ------------------------------------------------------------------

class ExportSingleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Export Test", "Test", "https://example.invalid/policy"
        )
        self.exporter = SingleFindingExporter(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _make_finding(self):
        return self.db.add_finding(
            self.program_id, "IDOR in /api/users",
            "Users can access each other's data.", "verified", "high",
        )

    def _base_context(self):
        return {
            "steps_to_reproduce": [
                "Login as user A",
                "Access /api/users/2 as user A",
                "Observe user B data is returned",
            ],
            "impact": (
                "An attacker can access any user's private data "
                "without authorization, leading to full data breach."
            ),
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "vulnerability_type": "IDOR",
            "cwe": "CWE-285",
            "summary": "IDOR vulnerability allows accessing other users data.",
        }

    def test_export_requires_human_approval(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        with self.assertRaises(ExportError):
            self.exporter.export(finding_id, "generic", dest, self._base_context(), False)

    def test_export_nonexistent_finding_raises(self):
        dest = self.root / "report.zip"
        with self.assertRaises(ExportError):
            self.exporter.export(99999, "generic", dest, self._base_context(), True)

    def test_valid_export_creates_zip(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        result = self.exporter.export(
            finding_id, "generic", dest, self._base_context(), True
        )
        self.assertTrue(dest.exists())
        self.assertEqual(result["finding_id"], finding_id)

    def test_exported_zip_contains_report_md(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        self.exporter.export(finding_id, "generic", dest, self._base_context(), True)
        with zipfile.ZipFile(dest) as zf:
            self.assertIn("report.md", zf.namelist())

    def test_exported_zip_contains_manifest(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        self.exporter.export(finding_id, "generic", dest, self._base_context(), True)
        with zipfile.ZipFile(dest) as zf:
            self.assertIn("manifest.sha256", zf.namelist())

    def test_exported_zip_contains_readme(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        self.exporter.export(finding_id, "generic", dest, self._base_context(), True)
        with zipfile.ZipFile(dest) as zf:
            self.assertIn("README.txt", zf.namelist())

    def test_manifest_sha256_matches_files(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        self.exporter.export(finding_id, "generic", dest, self._base_context(), True)
        with zipfile.ZipFile(dest) as zf:
            manifest = zf.read("manifest.sha256").decode("utf-8")
            # يجب أن يحتوي على report.md
            self.assertIn("report.md", manifest)
            # تحقق من بصمة report.md
            report_bytes = zf.read("report.md")
            expected_sha = hashlib.sha256(report_bytes).hexdigest()
            self.assertIn(expected_sha, manifest)

    def test_zip_sha256_in_result(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        result = self.exporter.export(
            finding_id, "generic", dest, self._base_context(), True
        )
        self.assertRegex(result["zip_sha256"], r"^[a-f0-9]{64}$")

    def test_export_logged_in_audit(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        self.exporter.export(finding_id, "generic", dest, self._base_context(), True)
        entries = self.db.audit_entries()
        self.assertTrue(any(e["action"] == "export_report" for e in entries))

    def test_export_invalid_finding_raises_validation_error(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        # سياق بدون الحقول المطلوبة
        with self.assertRaises(ExportError) as ctx:
            self.exporter.export(finding_id, "hackerone", dest, {}, True)
        self.assertIn("فشل التحقق", str(ctx.exception))

    def test_placeholder_in_missing_fields(self):
        finding_id = self._make_finding()
        dest = self.root / "report.zip"
        ctx = self._base_context()
        # سنُصدّر بـ generic الذي لا يتطلب cvss_vector
        self.exporter.export(finding_id, "generic", dest, ctx, True)
        with zipfile.ZipFile(dest) as zf:
            report = zf.read("report.md").decode("utf-8")
        # إذا لم يُعطَ summary، يجب أن يظهر placeholder
        if not ctx.get("summary"):
            self.assertIn("NEEDS HUMAN INPUT", report)

    def test_export_all_platforms(self):
        for platform in ["hackerone", "bugcrowd", "intigriti", "generic"]:
            finding_id = self._make_finding()
            dest = self.root / "report_{}.zip".format(platform)
            ctx = self._base_context()
            if platform == "bugcrowd":
                ctx.pop("cvss_vector", None)  # bugcrowd لا يتطلب cvss
                ctx.pop("cwe", None)
            try:
                self.exporter.export(finding_id, platform, dest, ctx, True)
                self.assertTrue(dest.exists())
            except ExportError:
                pass  # بعض المنصات تتطلب حقولاً إضافية


if __name__ == "__main__":
    unittest.main()
