"""تحليل بنية صفحات HTML محلياً (بلا شبكة) لاستخراج عناصر الواجهة في OpenClaw.

يُستخرج من HTML الخام: العناوين، والروابط، والأزرار، والنماذج وحقولها، والحقول
المستقلّة، مع **بصمة بنيوية** ثابتة تعتمد على الوسوم وأسماء العناصر لا على
النصوص — لرصد تغيّر تصميم الصفحة وإعادة تحليل العناصر عند تغيّره.

يعتمد على ``html.parser`` من المكتبة القياسية فقط، فلا يخرج أي طلب شبكة.
"""

import hashlib
from html.parser import HTMLParser
from urllib.parse import urljoin

MAX_HTML_CHARS = 4_000_000
MAX_LINKS = 200
MAX_BUTTONS = 100
MAX_FORMS = 50
MAX_FIELDS_PER_FORM = 100
MAX_HEADINGS = 50

#: وسوم لا تُحتسب نصوصها ولا بنيتها (محتوى غير مرئي).
_BLOCK_TAGS = frozenset({"script", "style", "template", "noscript", "svg"})

#: العناوين المعتمدة.
_HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})

#: أنواع الحقول التي تُحتسب زراً لا حقلاً.
_BUTTON_INPUT_TYPES = frozenset({"submit", "button", "reset", "image"})

#: مخططات الروابط المسموحة.
_ALLOWED_SCHEMES = ("http://", "https://")

_TRIM = 200


def _trim(text):
    text = " ".join((text or "").split())
    return text[:_TRIM]


class _DomParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title = ""
        self.headings = []
        self.links = []
        self.buttons = []
        self.forms = []
        self.inputs = []
        self._captures = []
        self._signature = []
        self._skip_depth = 0
        self._form = None

    # ---------------------------------------------------------------- وسوم
    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attr = {key.lower(): (value or "") for key, value in attrs}
        if tag in _BLOCK_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if tag == "title":
            self._captures.append({"kind": "title", "buffer": []})
            return
        if tag in _HEADING_TAGS and len(self.headings) < MAX_HEADINGS:
            self._signature.append(tag)
            self._captures.append({"kind": "heading", "tag": tag, "buffer": []})
            return
        if tag == "a":
            href = attr.get("href", "").strip()
            if self._is_usable_link(href) and len(self.links) < MAX_LINKS:
                self._signature.append("a")
                self._captures.append(
                    {"kind": "link", "href": href, "buffer": []}
                )
            return
        if tag == "form":
            if self._form is None and len(self.forms) < MAX_FORMS:
                self._form = {
                    "action": attr.get("action", "").strip(),
                    "method": (attr.get("method", "get") or "get").strip().lower(),
                    "fields": [],
                    "submit_text": "",
                }
                self.forms.append(self._form)
            self._signature.append("form")
            return
        if tag == "button":
            self._signature.append("button")
            if len(self.buttons) < MAX_BUTTONS:
                self._captures.append(
                    {"kind": "button", "attrs": attr, "buffer": []}
                )
            return
        if tag == "input":
            self._record_input(attr)
            return
        if tag in ("select", "textarea"):
            field = _field(attr, tag)
            self.inputs.append(field)
            if self._form is not None and len(self._form["fields"]) < MAX_FIELDS_PER_FORM:
                self._form["fields"].append(dict(field))
            self._signature.append(tag)
            return

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in _BLOCK_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth:
            return
        if tag == "form":
            self._form = None
            return
        if not self._captures:
            return
        expected = {"title": "title", "a": "link", "button": "button"}.get(tag)
        if tag in _HEADING_TAGS:
            expected = "heading"
        top = self._captures[-1]
        if top["kind"] == expected:
            self._captures.pop()
            self._finalize(top)

    def handle_data(self, data):
        if self._skip_depth or not data:
            return
        for capture in self._captures:
            capture["buffer"].append(data)

    # ------------------------------------------------------------- مساعدات
    def _is_usable_link(self, href):
        if not href:
            return False
        lowered = href.lower()
        if lowered.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return False
        return lowered.startswith(_ALLOWED_SCHEMES) or not _has_scheme(lowered)

    def _record_input(self, attr):
        itype = (attr.get("type", "text") or "text").strip().lower()
        if itype in _BUTTON_INPUT_TYPES:
            self._signature.append("input:button")
            if len(self.buttons) < MAX_BUTTONS:
                self.buttons.append(
                    {
                        "text": _trim(attr.get("value") or attr.get("name") or itype),
                        "name": attr.get("name", "").strip(),
                        "id": attr.get("id", "").strip(),
                        "type": itype,
                        "source": "input",
                    }
                )
            return
        field = _field(attr, itype)
        self.inputs.append(field)
        if self._form is not None and len(self._form["fields"]) < MAX_FIELDS_PER_FORM:
            self._form["fields"].append(dict(field))
        self._signature.append("input:{}".format(field["name"] or itype))

    def _finalize(self, capture):
        text = _trim("".join(capture["buffer"]))
        kind = capture["kind"]
        if kind == "title":
            self.title = text
        elif kind == "heading":
            if text:
                self.headings.append(text)
        elif kind == "link":
            self.links.append(
                {
                    "text": text,
                    "href": _resolve(self.base_url, capture["href"]),
                    "raw_href": capture["href"],
                }
            )
        elif kind == "button":
            attr = capture["attrs"]
            self.buttons.append(
                {
                    "text": text or _trim(attr.get("value") or attr.get("name")),
                    "name": attr.get("name", "").strip(),
                    "id": attr.get("id", "").strip(),
                    "type": attr.get("type", "button").strip().lower(),
                    "source": "button",
                }
            )

    def fingerprint(self):
        return hashlib.sha256("|".join(self._signature).encode("utf-8")).hexdigest()


def _has_scheme(lowered):
    return "://" in lowered or lowered.split(":", 1)[0] in {
        "http",
        "https",
        "ftp",
        "file",
        "javascript",
        "mailto",
        "tel",
        "data",
    }


def _resolve(base_url, href):
    try:
        return urljoin(base_url, href.strip())
    except ValueError:
        return href


def _field(attr, itype):
    return {
        "name": attr.get("name", "").strip(),
        "type": itype,
        "placeholder": attr.get("placeholder", "").strip(),
        "id": attr.get("id", "").strip(),
    }


def empty_dom(base_url=""):
    """تحليل فارغ لصفحة بلا HTML قابل للتحليل."""
    return {
        "base_url": base_url,
        "title": "",
        "headings": [],
        "links": [],
        "buttons": [],
        "forms": [],
        "inputs": [],
        "structure_fingerprint": hashlib.sha256(b"").hexdigest(),
        "element_count": 0,
        "truncated": False,
    }


def extract_dom(html, base_url=""):
    """يحلّل HTML خاماً ويعيد نموذج عناصر الواجهة بصيغة JSON-safe."""
    if not isinstance(html, str) or not html.strip():
        return empty_dom(base_url)
    truncated = len(html) > MAX_HTML_CHARS
    parser = _DomParser(base_url)
    try:
        parser.feed(html[:MAX_HTML_CHARS])
        parser.close()
    except Exception:  # HTMLParser نادراً ما يرمي، لكن لا نُسقط المهمة
        pass
    dom = {
        "base_url": base_url,
        "title": parser.title,
        "headings": parser.headings,
        "links": parser.links,
        "buttons": parser.buttons,
        "forms": parser.forms,
        "inputs": parser.inputs,
        "structure_fingerprint": parser.fingerprint(),
        "element_count": (
            len(parser.links)
            + len(parser.buttons)
            + len(parser.forms)
            + len(parser.headings)
        ),
        "truncated": truncated,
    }
    return dom


def find_link(dom, *, text=None, href=None):
    """يبحث عن رابط في نموذج DOM بالنص أو بالرابط (مطابقة جزئية غير حساسة للحالة)."""
    links = (dom or {}).get("links") or []
    if href:
        for link in links:
            if link.get("href") == href or link.get("raw_href") == href:
                return link
    if text:
        needle = text.strip().casefold()
        for link in links:
            if needle and needle in (link.get("text") or "").casefold():
                return link
    return None
