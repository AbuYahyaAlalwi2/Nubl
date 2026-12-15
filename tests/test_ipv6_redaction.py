"""اختبارات انحدار تنقية عناوين IPv6 في dataset_exporter.py

يغطي:
- العناوين المختصرة (::1) والموسّعة (2001:0db8:0000:...)
- العناوين الخاصة (fc00::/7) والمحلية (fe80::/10)
- العناوين المحجوزة (::ffff:0:0/96، IPv4-mapped)
- العناوين داخل أقواس مربعة RFC 3986 (http://[::1]/path)
- العناوين المضمّنة في النصوص والروابط
- عدم إفساد النصوص العادية أو JSON أو JSONL
- رفض المجموعة عند فشل التحقق النهائي
- صيغ zone-id (fe80::1%eth0)
"""
import json
import tempfile
import unittest
from pathlib import Path

from dataset_exporter import (
    DatasetExporter,
    contains_ipv6,
    is_valid_ipv6,
    redact_ipv6,
    redact_private_text,
    redact_values,
)


class IsValidIPv6Tests(unittest.TestCase):
    """يتحقق أن is_valid_ipv6 يقبل/يرفض الصيغ الصحيحة."""

    # --- عناوين صالحة ---
    def test_loopback(self):
        self.assertTrue(is_valid_ipv6("::1"))

    def test_full_address(self):
        self.assertTrue(is_valid_ipv6("2001:0db8:0000:0000:0000:0000:0000:0001"))

    def test_abbreviated(self):
        self.assertTrue(is_valid_ipv6("2001:db8::1"))

    def test_private_fc00(self):
        self.assertTrue(is_valid_ipv6("fc00::1"))

    def test_link_local_fe80(self):
        self.assertTrue(is_valid_ipv6("fe80::1"))

    def test_ipv4_mapped(self):
        self.assertTrue(is_valid_ipv6("::ffff:192.0.2.1"))

    def test_all_zeros(self):
        self.assertTrue(is_valid_ipv6("::"))

    def test_zone_id_stripped(self):
        # zone-id يُزال قبل التحقق
        self.assertTrue(is_valid_ipv6("fe80::1%eth0"))

    def test_documentation_range(self):
        self.assertTrue(is_valid_ipv6("2001:db8::cafe:babe"))

    # --- عناوين غير صالحة ---
    def test_plain_number_rejected(self):
        self.assertFalse(is_valid_ipv6("1234"))

    def test_mac_address_rejected(self):
        self.assertFalse(is_valid_ipv6("00:11:22:33:44:55"))

    def test_too_many_groups(self):
        self.assertFalse(is_valid_ipv6("1:2:3:4:5:6:7:8:9"))

    def test_ipv4_rejected(self):
        self.assertFalse(is_valid_ipv6("192.168.1.1"))

    def test_empty_string(self):
        self.assertFalse(is_valid_ipv6(""))


class RedactIPv6Tests(unittest.TestCase):
    """يتحقق من سلوك redact_ipv6 على النص المفرد."""

    def test_loopback_is_redacted(self):
        result = redact_ipv6("الخادم على ::1 محلياً")
        self.assertNotIn("::1", result)
        self.assertIn("[PRIVATE_DATA_REDACTED]", result)

    def test_full_address_is_redacted(self):
        addr = "2001:0db8:0000:0000:0000:0000:0000:0001"
        result = redact_ipv6("عنوان: " + addr)
        self.assertNotIn(addr, result)
        self.assertIn("[PRIVATE_DATA_REDACTED]", result)

    def test_abbreviated_address_is_redacted(self):
        result = redact_ipv6("وجدنا 2001:db8::1 في السجل")
        self.assertNotIn("2001:db8::1", result)

    def test_link_local_is_redacted(self):
        result = redact_ipv6("fe80::1")
        self.assertIn("[PRIVATE_DATA_REDACTED]", result)

    def test_ipv4_mapped_is_redacted(self):
        result = redact_ipv6("العنوان ::ffff:192.0.2.1 مضمّن")
        self.assertNotIn("::ffff:192.0.2.1", result)

    def test_bracketed_url_is_redacted(self):
        result = redact_ipv6("http://[2001:db8::1]:8080/api")
        self.assertNotIn("2001:db8::1", result)
        self.assertIn("[PRIVATE_DATA_REDACTED]", result)

    def test_bracketed_loopback_url_is_redacted(self):
        result = redact_ipv6("وصل إلى http://[::1]/admin")
        self.assertNotIn("::1", result)

    def test_zone_id_address_is_redacted(self):
        result = redact_ipv6("النطاق fe80::1%eth0 المحلي")
        self.assertNotIn("fe80::1", result)

    def test_plain_text_unchanged(self):
        text = "مرحباً بالعالم"
        self.assertEqual(redact_ipv6(text), text)

    def test_ipv4_unchanged(self):
        # IPv4 ليس من مسؤولية redact_ipv6
        text = "العنوان 192.168.1.1"
        self.assertEqual(redact_ipv6(text), text)

    def test_mac_address_unchanged(self):
        text = "MAC: 00:11:22:33:44:55"
        self.assertEqual(redact_ipv6(text), text)

    def test_port_number_unchanged(self):
        text = "منفذ 8080 مفتوح"
        self.assertEqual(redact_ipv6(text), text)

    def test_multiple_addresses_all_redacted(self):
        text = "من 2001:db8::1 إلى ::1"
        result = redact_ipv6(text)
        self.assertNotIn("2001:db8::1", result)
        self.assertNotIn("::1", result)
        self.assertEqual(result.count("[PRIVATE_DATA_REDACTED]"), 2)

    def test_all_zeros_is_redacted(self):
        result = redact_ipv6("العنوان الصفري هو ::")
        self.assertIn("[PRIVATE_DATA_REDACTED]", result)

    def test_private_fc00_is_redacted(self):
        result = redact_ipv6("الشبكة fc00::1 خاصة")
        self.assertNotIn("fc00::1", result)


class ContainsIPv6Tests(unittest.TestCase):
    """يتحقق من سلوك contains_ipv6."""

    def test_text_with_ipv6_returns_true(self):
        self.assertTrue(contains_ipv6("الخادم ::1"))

    def test_text_with_bracketed_ipv6_returns_true(self):
        self.assertTrue(contains_ipv6("http://[2001:db8::1]/"))

    def test_clean_text_returns_false(self):
        self.assertFalse(contains_ipv6("لا يوجد عنوان هنا"))

    def test_ipv4_only_returns_false(self):
        self.assertFalse(contains_ipv6("العنوان 192.168.1.1"))

    def test_after_redaction_returns_false(self):
        redacted = redact_ipv6("2001:db8::1")
        self.assertFalse(contains_ipv6(redacted))


class RedactPrivateTextIPv6Tests(unittest.TestCase):
    """يتحقق أن redact_private_text ينقّي IPv6 ضمن دالة التنقية الكاملة."""

    def test_ipv6_in_plain_text(self):
        result = redact_private_text("وجد فريق التحقيق 2001:db8::cafe في السجل")
        self.assertFalse(contains_ipv6(result))

    def test_ipv6_in_url(self):
        # يجب ألا يكون هناك تسرب حتى لو جاء IPv6 داخل رابط
        result = redact_private_text("http://[::1]:9200/index")
        self.assertFalse(contains_ipv6(result))

    def test_json_structure_not_corrupted(self):
        # يجب ألا تُفسد التنقية بنية JSON
        data = {"host": "2001:db8::1", "port": 443}
        cleaned = redact_values(data)
        self.assertFalse(contains_ipv6(json.dumps(cleaned)))
        # البيانات الأخرى بقيت سليمة
        self.assertEqual(cleaned["port"], 443)

    def test_nested_dict_ipv6_cleaned(self):
        data = {"network": {"primary": "fe80::1", "secondary": "::1"}}
        cleaned = redact_values(data)
        serialized = json.dumps(cleaned)
        self.assertFalse(contains_ipv6(serialized))

    def test_list_ipv6_cleaned(self):
        data = ["fe80::1", "2001:db8::cafe", "نص عادي"]
        cleaned = redact_values(data)
        for item in cleaned:
            self.assertFalse(contains_ipv6(str(item)))

    def test_non_string_values_unchanged(self):
        # الأرقام والقيم المنطقية لا تتغير
        self.assertEqual(redact_values(42), 42)
        self.assertEqual(redact_values(True), True)
        self.assertIsNone(redact_values(None))


class ExportJsonlIPv6LeakTests(unittest.TestCase):
    """يتحقق من رفض export_jsonl عند وجود تسرب IPv6."""

    def _make_db_with_finding(self):
        """ينشئ قاعدة بيانات مؤقتة بنتيجة بحث واحدة للاختبار."""
        import tempfile
        from storage import Database

        temp_dir = tempfile.mkdtemp()
        db = Database(Path(temp_dir) / "nubl.sqlite3")
        prog_id = db.add_program("Test Program", "Test", "https://example.invalid/policy")
        db.add_finding(
            prog_id,
            "Authentication bypass",
            "No IPv6 in this description",
            "verified",
            "high",
        )
        return db, temp_dir

    def test_clean_export_succeeds(self):
        db, temp_dir = self._make_db_with_finding()
        exporter = DatasetExporter(db)
        records = exporter.build_records()
        fp = records[0]["_deduplication_sha256"]
        dest = Path(temp_dir) / "out.jsonl"
        result = exporter.export_jsonl(str(dest), review_records=[fp])
        self.assertEqual(result["record_count"], 1)

    def test_ipv6_in_built_record_causes_rejection(self):
        """يتحقق أن التحقق النهائي يرفض السجل إذا نجا IPv6 بعد التنقية."""
        # نُنشئ مُصدِّراً ونُعدِّل build_records لحقن عنوان IPv6 لأغراض الاختبار
        db, temp_dir = self._make_db_with_finding()
        exporter = DatasetExporter(db)

        original_build = exporter.build_records

        def patched_build(**kwargs):
            recs = original_build(**kwargs)
            # نحقن IPv6 في سجل لمحاكاة فشل التنقية
            if recs:
                recs[0]["result"]["_leaked_ip"] = "2001:db8::1"
                # نُعيد حساب بصمة السجل لأن القيمة تغيّرت
                import hashlib, json as _json
                fingerprint = hashlib.sha256(
                    _json.dumps(recs[0], ensure_ascii=False, sort_keys=True).encode()
                ).hexdigest()
                recs[0]["_deduplication_sha256"] = fingerprint
            return recs

        exporter.build_records = patched_build
        records = exporter.build_records()
        fp = records[0]["_deduplication_sha256"]
        dest = Path(temp_dir) / "leak_test.jsonl"

        with self.assertRaises(ValueError) as ctx:
            exporter.export_jsonl(str(dest), review_records=[fp])
        self.assertIn("IPv6", str(ctx.exception))
        # يجب ألا يُنشأ ملف الوجهة
        self.assertFalse(dest.exists())


class RedactIPv6EdgeCasesTests(unittest.TestCase):
    """حالات حدّية لا تُفسد النصوص الصالحة."""

    def test_arabic_text_unchanged(self):
        text = "تحليل الثغرة أظهر نتيجة إيجابية"
        self.assertEqual(redact_ipv6(text), text)

    def test_json_string_not_corrupted_by_escaping(self):
        # مسار Windows داخل JSON لا يجب أن يُفسد
        data = {"path": "C:\\Users\\test\\nubl.db"}
        cleaned = redact_values(data)
        serialized = json.dumps(cleaned, ensure_ascii=False)
        # يجب أن يكون صالح JSON
        parsed = json.loads(serialized)
        self.assertIn("path", parsed)

    def test_colon_in_time_string_unchanged(self):
        # الوقت مثل 14:30:00 لا يُنقَّى
        text = "الوقت 14:30:00"
        self.assertEqual(redact_ipv6(text), text)

    def test_jsonl_line_valid_after_redaction(self):
        record = {
            "instruction": "فحص",
            "context": {"host": "2001:db8::1", "note": "مشبوه"},
        }
        cleaned = redact_values(record)
        line = json.dumps(cleaned, ensure_ascii=False, sort_keys=True)
        # يجب أن يكون السطر JSON صالح
        parsed = json.loads(line)
        self.assertFalse(contains_ipv6(line))
        self.assertEqual(parsed["instruction"], "فحص")

    def test_very_long_text_with_embedded_ipv6(self):
        prefix = "نص طويل " * 100
        suffix = " ونهاية"
        text = prefix + "2001:db8::cafe" + suffix
        result = redact_ipv6(text)
        self.assertFalse(contains_ipv6(result))
        self.assertIn("نص طويل", result)

    def test_multiple_ipv6_formats_in_one_string(self):
        text = "عناوين: ::1 و fe80::1 و 2001:db8::1 وhttp://[::ffff:0:0]/test"
        result = redact_ipv6(text)
        self.assertFalse(contains_ipv6(result))

    def test_bracketed_ipv6_with_port_is_redacted(self):
        result = redact_ipv6("[2001:db8::1]:8080")
        self.assertNotIn("2001:db8::1", result)

    def test_all_ipv6_address_types(self):
        cases = [
            "::1",                        # loopback
            "2001:db8::1",                # documentation
            "fc00::1",                    # unique local
            "fe80::1",                    # link-local
            "::ffff:192.0.2.1",           # IPv4-mapped
            "::",                          # all zeros
            "2001:db8::",                  # trailing double colon
            "::2001:db8",                  # leading double colon
            "2001:db8:0:0:0:0:0:1",       # fully expanded
        ]
        for addr in cases:
            with self.subTest(addr=addr):
                result = redact_ipv6("عنوان: " + addr + " في السجل")
                self.assertNotIn(addr, result, msg="لم يُنقَّ العنوان: {}".format(addr))


if __name__ == "__main__":
    unittest.main()
