"""اختبارات محلّل بنية الصفحة (OpenClaw DOM)."""

import unittest

from core.analyzers.dom_extractor import (
    empty_dom,
    extract_dom,
    find_link,
)

PAGE = """
<html><head><title>بوابة نُبل</title>
<style>.x{color:red}</style><script>var a = "secret";</script></head>
<body>
  <h1>مرحباً</h1>
  <h2>الأقسام</h2>
  <a href="/about">عن الموقع</a>
  <a href="https://example.com/contact">اتصل بنا</a>
  <a href="#top">للأعلى</a>
  <a href="javascript:void(0)">تنفيذ</a>
  <form action="/submit" method="post">
    <input type="text" name="fullname" placeholder="الاسم">
    <input type="password" name="password">
    <input type="submit" value="إرسال">
    <select name="country"><option>SA</option></select>
    <textarea name="note"></textarea>
  </form>
  <button name="refresh" type="button">تحديث</button>
</body></html>
"""


class DomExtractorTests(unittest.TestCase):
    def test_extracts_title_headings_links_buttons_forms(self):
        dom = extract_dom(PAGE, "https://example.com/")
        self.assertEqual(dom["title"], "بوابة نُبل")
        self.assertEqual(dom["headings"], ["مرحباً", "الأقسام"])
        hrefs = [link["href"] for link in dom["links"]]
        self.assertIn("https://example.com/about", hrefs)
        self.assertIn("https://example.com/contact", hrefs)
        # روابط المرساة والجافاسكربت لا تُحتسب.
        self.assertEqual(len(dom["links"]), 2)
        self.assertEqual(len(dom["forms"]), 1)
        form = dom["forms"][0]
        self.assertEqual(form["action"], "/submit")
        self.assertEqual(form["method"], "post")
        names = [field["name"] for field in form["fields"]]
        self.assertIn("fullname", names)
        self.assertIn("password", names)
        self.assertIn("country", names)
        self.assertIn("note", names)
        button_texts = [button["text"] for button in dom["buttons"]]
        self.assertIn("إرسال", button_texts)
        self.assertIn("تحديث", button_texts)

    def test_script_and_style_content_is_ignored(self):
        dom = extract_dom(PAGE, "https://example.com/")
        joined = " ".join(dom["headings"]) + " " + " ".join(
            link["text"] for link in dom["links"]
        )
        self.assertNotIn("secret", joined)
        self.assertNotIn("color:red", joined)

    def test_fingerprint_is_stable_across_text_changes(self):
        first = extract_dom(PAGE, "https://example.com/")
        changed_text = PAGE.replace("مرحباً", "أهلاً وسهلاً").replace(
            "عن الموقع", "معلومات عنّا"
        )
        second = extract_dom(changed_text, "https://example.com/")
        self.assertEqual(
            first["structure_fingerprint"], second["structure_fingerprint"]
        )

    def test_fingerprint_changes_when_structure_changes(self):
        first = extract_dom(PAGE, "https://example.com/")
        changed_structure = PAGE.replace(
            '<button name="refresh" type="button">تحديث</button>', ""
        )
        second = extract_dom(changed_structure, "https://example.com/")
        self.assertNotEqual(
            first["structure_fingerprint"], second["structure_fingerprint"]
        )

    def test_empty_html_returns_empty_dom(self):
        self.assertEqual(extract_dom("", "https://example.com/"), empty_dom("https://example.com/"))
        self.assertEqual(extract_dom(None), empty_dom(""))

    def test_find_link_by_text_and_href(self):
        dom = extract_dom(PAGE, "https://example.com/")
        self.assertEqual(
            find_link(dom, text="اتصل")["href"], "https://example.com/contact"
        )
        self.assertEqual(
            find_link(dom, href="https://example.com/about")["text"], "عن الموقع"
        )
        self.assertIsNone(find_link(dom, text="غير موجود"))

    def test_truncated_flag_for_oversized_html(self):
        dom = extract_dom("a" * 10, "https://example.com/")
        self.assertFalse(dom["truncated"])


if __name__ == "__main__":
    unittest.main()
