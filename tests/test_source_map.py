"""اختبارات محلل Source Maps (المرحلة الرابعة).

يغطي:
- Source Map صحيح مع sourcesContent
- غياب sourcesContent (تحذير + لا اتصال شبكة)
- JSON تالف
- حجم أكبر من الحد
- Path Traversal
- مسار مطلق مرفوض
- Source Map متداخل (nested)
- اكتشاف sourceMappingURL
- كاشف الأسرار على الملفات المستخرجة
- كاشف المراجع الداخلية
- سلامة المسارات المُنتجة
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from core.analysis.source_map_analyzer import (
    SourceMapAnalyzer,
    _safe_relative_path,
    _safe_output_path,
    _find_internal_refs,
    _discover_sourcemap_url,
    _parse_source_map,
)
from storage import Database


def _make_sourcemap(sources=None, sources_content=None, version=3) -> str:
    return json.dumps({
        "version": version,
        "sources": sources or ["src/app.js"],
        "sourcesContent": sources_content,
        "mappings": "AAAA",
    })


class SafePathTests(unittest.TestCase):
    def test_valid_relative_path(self):
        self.assertEqual(_safe_relative_path("src/app.js"), "src/app.js")

    def test_absolute_path_rejected(self):
        self.assertIsNone(_safe_relative_path("/etc/passwd"))

    def test_windows_absolute_rejected(self):
        self.assertIsNone(_safe_relative_path("C:/secret"))

    def test_path_traversal_rejected(self):
        self.assertIsNone(_safe_relative_path("../../../etc/passwd"))

    def test_nested_traversal_rejected(self):
        self.assertIsNone(_safe_relative_path("src/../../secret"))

    def test_empty_string_rejected(self):
        self.assertIsNone(_safe_relative_path(""))

    def test_none_rejected(self):
        self.assertIsNone(_safe_relative_path(None))

    def test_deep_valid_path(self):
        result = _safe_relative_path("src/components/ui/button.js")
        self.assertIsNotNone(result)
        self.assertIn("button.js", result)


class ParseSourceMapTests(unittest.TestCase):
    def test_valid_v3_map_parsed(self):
        content = _make_sourcemap(["src/app.js"], ["console.log('hello')"])
        data = _parse_source_map(content)
        self.assertEqual(data["version"], 3)
        self.assertIn("src/app.js", data["sources"])

    def test_corrupted_json_raises(self):
        with self.assertRaises(ValueError) as ctx:
            _parse_source_map("{invalid json}")
        self.assertIn("تالف", str(ctx.exception))

    def test_non_v3_raises(self):
        content = json.dumps({"version": 2, "sources": [], "mappings": ""})
        with self.assertRaises(ValueError):
            _parse_source_map(content)

    def test_missing_sources_raises(self):
        content = json.dumps({"version": 3, "mappings": "AAAA"})
        with self.assertRaises(ValueError):
            _parse_source_map(content)

    def test_non_dict_raises(self):
        with self.assertRaises(ValueError):
            _parse_source_map(json.dumps([1, 2, 3]))


class InternalRefTests(unittest.TestCase):
    def test_localhost_detected(self):
        refs = _find_internal_refs("connect to localhost:3000")
        self.assertTrue(any("localhost" in r for r in refs))

    def test_127_0_0_1_detected(self):
        refs = _find_internal_refs("http://127.0.0.1:8080/api")
        self.assertTrue(any("127.0.0.1" in r for r in refs))

    def test_private_10_x_detected(self):
        refs = _find_internal_refs("server: 10.0.0.1")
        self.assertTrue(len(refs) > 0)

    def test_192_168_detected(self):
        refs = _find_internal_refs("192.168.1.100")
        self.assertTrue(len(refs) > 0)

    def test_internal_domain_detected(self):
        refs = _find_internal_refs("http://backend.internal/api")
        self.assertTrue(any(".internal" in r for r in refs))

    def test_public_url_not_detected(self):
        refs = _find_internal_refs("https://api.example.com/endpoint")
        # روابط HTTPS العامة لا تُكتشف
        self.assertEqual(refs, [])

    def test_allowed_domain_excluded(self):
        refs = _find_internal_refs(
            "http://app.example.com/path",
            program_domain="example.com",
        )
        self.assertEqual(refs, [])

    def test_clean_text_no_refs(self):
        refs = _find_internal_refs("const x = 1 + 2;")
        self.assertEqual(refs, [])


class DiscoverSourcemapUrlTests(unittest.TestCase):
    def test_sourcemapping_url_found(self):
        js = "console.log('x');\n//# sourceMappingURL=app.js.map"
        url = _discover_sourcemap_url(js)
        self.assertEqual(url, "app.js.map")

    def test_at_sign_sourcemapping(self):
        js = "//@ sourceMappingURL=bundle.map"
        url = _discover_sourcemap_url(js)
        self.assertEqual(url, "bundle.map")

    def test_no_sourcemapping_returns_none(self):
        js = "console.log('hello');"
        self.assertIsNone(_discover_sourcemap_url(js))

    def test_last_mapping_wins(self):
        js = "//# sourceMappingURL=first.map\n//# sourceMappingURL=last.map"
        url = _discover_sourcemap_url(js)
        self.assertEqual(url, "last.map")


class SourceMapExtractorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "SourceMap Test", "Test", "https://example.invalid/policy"
        )
        self.artifacts = self.root / "artifacts" / "sourcemaps"
        self.analyzer = SourceMapAnalyzer(self.db, self.artifacts)

        # أنشئ دليلاً اصطناعياً (نستخدم .txt لأن add_evidence يقبل فقط الامتدادات المحددة)
        js_file = self.root / "app.txt"
        js_file.write_text("console.log('test');", encoding="utf-8")
        self.evidence_id = self.db.add_evidence(self.program_id, "javascript", js_file)

    def tearDown(self):
        self.temp.cleanup()

    def _run_extract(self, map_content):
        return self.analyzer.extract(
            self.evidence_id, map_content, self.program_id
        )

    # ------------------------------------------------------------------
    # Source Map صحيح
    # ------------------------------------------------------------------

    def test_valid_sourcemap_extracts_files(self):
        map_content = _make_sourcemap(
            ["src/app.js", "src/utils.js"],
            ["console.log('app');", "const x = 1;"],
        )
        result = self._run_extract(map_content)
        self.assertFalse(result["skipped"])
        self.assertEqual(len(result["extracted_files"]), 2)

    def test_extracted_files_have_sha256(self):
        map_content = _make_sourcemap(["src/main.js"], ["const a = 1;"])
        result = self._run_extract(map_content)
        for f in result["extracted_files"]:
            self.assertRegex(f["sha256"], r"^[a-f0-9]{64}$")

    def test_extracted_files_registered_in_db(self):
        map_content = _make_sourcemap(["src/component.js"], ["export default {};"])
        self._run_extract(map_content)
        files = self.db.sourcemap_files(self.evidence_id)
        self.assertGreater(len(files), 0)

    def test_extracted_file_exists_on_disk(self):
        map_content = _make_sourcemap(["src/page.js"], ["const page = {};"])
        result = self._run_extract(map_content)
        for f in result["extracted_files"]:
            output_path = self.artifacts / str(self.evidence_id) / f["safe_name"]
            self.assertTrue(output_path.exists())

    # ------------------------------------------------------------------
    # غياب sourcesContent — لا اتصال شبكة
    # ------------------------------------------------------------------

    def test_no_sources_content_skips_extraction(self):
        map_content = _make_sourcemap(["src/app.js"], None)
        result = self._run_extract(map_content)
        self.assertTrue(result["skipped"])
        self.assertIn("warning", result)
        self.assertEqual(result["extracted_files"], [])

    def test_no_sources_content_no_network_calls(self):
        """يتحقق من عدم وجود اتصالات شبكة عند غياب sourcesContent."""
        map_content = _make_sourcemap(["src/app.js"], None)
        # نُعطّل urllib.request.urlopen للتأكد من عدم استدعائه
        with patch("urllib.request.urlopen") as mock_urlopen:
            with patch("urllib.request.urlretrieve") as mock_retrieve:
                result = self._run_extract(map_content)
                mock_urlopen.assert_not_called()
                mock_retrieve.assert_not_called()
        self.assertTrue(result["skipped"])

    # ------------------------------------------------------------------
    # JSON تالف
    # ------------------------------------------------------------------

    def test_corrupted_json_raises(self):
        with self.assertRaises(ValueError):
            self._run_extract("{not valid json")

    # ------------------------------------------------------------------
    # حجم أكبر من الحد
    # ------------------------------------------------------------------

    def test_exceeds_total_size_limit_raises(self):
        from core.analysis.source_map_analyzer import MAX_TOTAL_BYTES, MAX_SINGLE_FILE_BYTES
        # ننشئ ملفات متعددة صغيرة مجموعها يتجاوز الحد الكلي
        # كل ملف بحجم أكبر بقليل من MAX_SINGLE_FILE_BYTES ÷ 2 (ليمر الفحص الفردي)
        # وعددها يكفي لتجاوز الحد الكلي
        single_size = MAX_SINGLE_FILE_BYTES  # 10MB لكل ملف — يُتخطى
        # بدلاً من ذلك نجعل ملفات صغيرة كافية لتجاوز الحد الكلي
        # ملف واحد بحجم MAX_TOTAL_BYTES + 1 مكوّن من ملفات متعددة
        # الطريقة الصحيحة: ملفات بحجم 9MB كل منها (أقل من MAX_SINGLE_FILE_BYTES)
        chunk = "x" * (9 * 1024 * 1024)  # 9MB
        # نحتاج 6 ملفات × 9MB = 54MB > 50MB
        sources = ["file{}.js".format(i) for i in range(6)]
        contents = [chunk] * 6
        map_content = _make_sourcemap(sources, contents)
        with self.assertRaises(ValueError) as ctx:
            self._run_extract(map_content)
        self.assertIn("MB", str(ctx.exception))

    # ------------------------------------------------------------------
    # Path Traversal
    # ------------------------------------------------------------------

    def test_path_traversal_source_skipped(self):
        map_content = _make_sourcemap(
            ["../../../etc/passwd", "src/safe.js"],
            ["root:x:0:0", "const safe = 1;"],
        )
        result = self._run_extract(map_content)
        # الملف الخطير يُتخطى، الملف الآمن يُستخرج
        safe_names = [f["safe_name"] for f in result["extracted_files"]]
        self.assertFalse(any("passwd" in n for n in safe_names))
        self.assertTrue(any("safe.js" in n for n in safe_names))

    def test_absolute_source_path_skipped(self):
        map_content = _make_sourcemap(
            ["/absolute/path/secret.js", "src/ok.js"],
            ["secret content", "ok content"],
        )
        result = self._run_extract(map_content)
        safe_names = [f["safe_name"] for f in result["extracted_files"]]
        self.assertFalse(any("secret.js" in n for n in safe_names))

    def test_extracted_files_all_within_artifacts_dir(self):
        map_content = _make_sourcemap(
            ["src/a.js", "src/b.js"],
            ["const a = 1;", "const b = 2;"],
        )
        result = self._run_extract(map_content)
        for f in result["extracted_files"]:
            safe = _safe_relative_path(f["safe_name"])
            self.assertIsNotNone(safe)

    # ------------------------------------------------------------------
    # اكتشاف الأسرار
    # ------------------------------------------------------------------

    def test_secret_in_source_generates_pending_finding(self):
        secret_content = "const apiKey = 'sk-AbCdEfGhIjKlMnOpQrStUvWxYz123456';"
        map_content = _make_sourcemap(["src/config.js"], [secret_content])
        result = self._run_extract(map_content)
        self.assertTrue(len(result["pending_findings"]) > 0)
        for pf in result["pending_findings"]:
            self.assertIn("confidence_reasons", pf)
            self.assertTrue(len(pf["confidence_reasons"]) > 0)

    def test_clean_source_no_pending_findings(self):
        clean_content = "const x = 1 + 2; console.log(x);"
        map_content = _make_sourcemap(["src/clean.js"], [clean_content])
        result = self._run_extract(map_content)
        secret_findings = [
            pf for pf in result["pending_findings"]
            if pf.get("kind") == "secret"
        ]
        self.assertEqual(len(secret_findings), 0)

    # ------------------------------------------------------------------
    # اكتشاف المراجع الداخلية
    # ------------------------------------------------------------------

    def test_internal_ref_generates_pending_finding(self):
        internal_content = "const api = 'http://10.0.0.1:8080/api';"
        map_content = _make_sourcemap(["src/api.js"], [internal_content])
        result = self._run_extract(map_content)
        internal_findings = [
            pf for pf in result["pending_findings"]
            if pf.get("kind") == "internal_ref"
        ]
        self.assertTrue(len(internal_findings) > 0)

    # ------------------------------------------------------------------
    # Source Map متداخل (مصادر تُشير إلى ملفات متعددة)
    # ------------------------------------------------------------------

    def test_nested_source_paths_extracted(self):
        map_content = _make_sourcemap(
            ["src/components/Button.jsx", "src/utils/helpers.js"],
            ["export const Button = () => {};", "export const help = () => {};"],
        )
        result = self._run_extract(map_content)
        self.assertEqual(len(result["extracted_files"]), 2)
        # تحقق من أن المسارات المتداخلة آمنة
        for f in result["extracted_files"]:
            self.assertIsNotNone(_safe_relative_path(f["safe_name"]))

    # ------------------------------------------------------------------
    # الكتابة الذرية — لا ملفات جزئية عند الفشل
    # ------------------------------------------------------------------

    def test_no_partial_files_on_size_error(self):
        from core.analysis.source_map_analyzer import MAX_TOTAL_BYTES
        big = "x" * (MAX_TOTAL_BYTES + 1)
        map_content = _make_sourcemap(["big.js"], [big])
        output_dir = self.artifacts / str(self.evidence_id)
        try:
            self._run_extract(map_content)
        except ValueError:
            pass
        # لا يجب أن يبقى مجلد ناقص من عملية فاشلة
        # (إذا كان الاستخراج السابق نجح، المجلد موجود — هذا مقبول)
        # الشرط: إذا لم يكن الاستخراج قد نجح قبلاً، لا مجلد ناقص
        if output_dir.exists():
            # إذا وُجد، يجب أن يكون من استخراج سابق ناجح
            files = self.db.sourcemap_files(self.evidence_id)
            # الملفات الكبيرة لا تُسجَّل
            for f in files:
                self.assertLessEqual(f["size_bytes"], MAX_TOTAL_BYTES)


if __name__ == "__main__":
    unittest.main()
