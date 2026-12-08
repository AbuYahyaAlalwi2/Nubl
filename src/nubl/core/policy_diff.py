"""Local line-by-line policy comparison; it grants no authorization."""
from __future__ import annotations

import difflib


def compare_policy_texts(old: str, new: str, *, max_chars: int = 2_000_000) -> str:
    """Return a unified diff of supplied snapshots without network access.

    The result is for human review, not a policy interpretation or scope change.
    Work is bounded to avoid running difflib on extremely large text inputs.
    """
    if not isinstance(old, str) or not isinstance(new, str):
        raise TypeError("نسخ السياسات يجب أن تكون نصوصاً")
    if len(old) + len(new) > max_chars:
        raise ValueError("النصان يتجاوزان حد المقارنة المحلي")
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    if len(a) + len(b) > 20_000:
        raise ValueError("عدد الأسطر يتجاوز حد المقارنة المحلي")
    if old == new:
        return "لا يوجد اختلاف بين النصين."
    result = "".join(difflib.unified_diff(a, b, fromfile="old", tofile="new", lineterm="\n"))
    return result or "توجد اختلافات في نهايات الأسطر أو شكل النص؛ راجع النسخ الأصلية."
