"""التحقق من صحة النتيجة قبل التصدير — Validator.

يُعيد قائمة أخطاء (فارغة = صالح للتصدير).
"""
from __future__ import annotations

import re
from typing import Any

from nubl.reports.cvss import parse_vector, CVSSError

# ------------------------------------------------------------------
# جدول CWE داخلي (مجموعة شائعة)
# ------------------------------------------------------------------
KNOWN_CWE = {
    "CWE-20",   # Improper Input Validation
    "CWE-22",   # Path Traversal
    "CWE-78",   # OS Command Injection
    "CWE-79",   # XSS
    "CWE-80",   # XSS (Basic)
    "CWE-89",   # SQL Injection
    "CWE-90",   # LDAP Injection
    "CWE-94",   # Code Injection
    "CWE-116",  # Improper Encoding
    "CWE-200",  # Sensitive Data Exposure
    "CWE-209",  # Error Message Info Exposure
    "CWE-250",  # Excessive Privileges
    "CWE-269",  # Improper Privilege Management
    "CWE-285",  # Improper Authorization
    "CWE-287",  # Improper Authentication
    "CWE-295",  # Improper Cert Validation
    "CWE-300",  # Channel Accessible by Non-Endpoint
    "CWE-306",  # Missing Authentication
    "CWE-307",  # Brute Force
    "CWE-310",  # Cryptographic Issues
    "CWE-312",  # Cleartext Storage of Sensitive Info
    "CWE-319",  # Cleartext Transmission
    "CWE-326",  # Inadequate Encryption Strength
    "CWE-327",  # Broken Cryptographic Algorithm
    "CWE-330",  # Insufficient Random Values
    "CWE-331",  # Insufficient Entropy
    "CWE-338",  # Weak PRNG
    "CWE-345",  # Insufficient Verification
    "CWE-346",  # Origin Validation Error
    "CWE-352",  # CSRF
    "CWE-359",  # Privacy Violation
    "CWE-384",  # Session Fixation
    "CWE-400",  # Resource Exhaustion
    "CWE-434",  # Unrestricted File Upload
    "CWE-476",  # NULL Pointer Dereference
    "CWE-502",  # Deserialization of Untrusted Data
    "CWE-521",  # Weak Password
    "CWE-522",  # Insufficiently Protected Credentials
    "CWE-532",  # Sensitive Info in Log Files
    "CWE-601",  # Open Redirect
    "CWE-611",  # XXE
    "CWE-614",  # Sensitive Cookie without Secure Flag
    "CWE-640",  # Weak Password Recovery
    "CWE-643",  # XPath Injection
    "CWE-693",  # Protection Mechanism Failure
    "CWE-732",  # Incorrect Permission
    "CWE-770",  # Resource Allocation without Limits
    "CWE-787",  # Out-of-bounds Write
    "CWE-798",  # Hard-coded Credentials
    "CWE-830",  # Inclusion of Web Functionality from Untrusted Source
    "CWE-918",  # SSRF
    "CWE-943",  # Improper Neutralization of Special Elements in Data Query Logic
}

# ------------------------------------------------------------------
# الحقول المطلوبة لكل منصة
# ------------------------------------------------------------------
PLATFORM_REQUIRED_FIELDS: dict[str, list[str]] = {
    "hackerone": [
        "title", "severity", "cvss_vector", "vulnerability_type",
        "steps_to_reproduce", "impact", "cwe",
    ],
    "bugcrowd": [
        "title", "severity", "vulnerability_type",
        "steps_to_reproduce", "impact",
    ],
    "intigriti": [
        "title", "severity", "cvss_vector",
        "steps_to_reproduce", "impact", "cwe",
    ],
    "generic": [
        "title", "severity", "steps_to_reproduce", "impact",
    ],
}

SUPPORTED_PLATFORMS = set(PLATFORM_REQUIRED_FIELDS.keys())


def validate(finding: dict, platform: str) -> list[str]:
    """يتحقق من صحة النتيجة للمنصة المحددة.

    :returns: قائمة أخطاء — فارغة تعني صالح للتصدير.
    """
    errors: list[str] = []
    platform = platform.lower().strip()

    if platform not in SUPPORTED_PLATFORMS:
        errors.append(
            "منصة غير مدعومة: '{}'. المدعومة: {}".format(
                platform, sorted(SUPPORTED_PLATFORMS)
            )
        )
        return errors

    required = PLATFORM_REQUIRED_FIELDS[platform]

    # 1. الحقول المطلوبة
    for field in required:
        value = finding.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            errors.append(
                "[NEEDS HUMAN INPUT: {}] الحقل '{}' مطلوب لمنصة {}.".format(
                    field, field, platform
                )
            )

    # 2. صحة CVSS (إذا وُجد)
    cvss_vector = finding.get("cvss_vector", "")
    if cvss_vector:
        try:
            parse_vector(str(cvss_vector))
        except CVSSError as error:
            errors.append("متجه CVSS غير صالح: {}".format(error))

    # 3. CWE (إذا وُجد)
    cwe = str(finding.get("cwe", "")).strip().upper()
    if cwe:
        if not re.fullmatch(r"CWE-\d+", cwe):
            errors.append("صيغة CWE غير صالحة: '{}'. المتوقع: CWE-N".format(cwe))
        elif cwe not in KNOWN_CWE:
            errors.append(
                "CWE '{}' غير موجود في الجدول المحلي. تحقق من الرقم أو أضفه يدوياً.".format(cwe)
            )

    # 4. خطوات التكرار (قائمة غير فارغة بعنصرين على الأقل)
    steps = finding.get("steps_to_reproduce")
    if steps is not None:
        if not isinstance(steps, (list, tuple)):
            errors.append("steps_to_reproduce يجب أن تكون قائمة.")
        elif len([s for s in steps if str(s).strip()]) < 2:
            errors.append(
                "steps_to_reproduce يجب أن تحتوي على عنصرين غير فارغين على الأقل."
            )

    # 5. وصف الأثر (40 حرف على الأقل)
    impact = str(finding.get("impact", "")).strip()
    if impact and len(impact) < 40:
        errors.append(
            "وصف الأثر (impact) يجب أن يحتوي على 40 حرفاً على الأقل "
            "(الحالي: {} حرف).".format(len(impact))
        )

    return errors
