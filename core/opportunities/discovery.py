import re
import unicodedata

_REGION_TERMS = {
    "Saudi Arabia": (
        "saudi arabia",
        "saudi",
        "kingdom of saudi arabia",
        "المملكة العربية السعودية",
        "السعودية",
        "سعودي",
    ),
    "GCC": ("gcc", "gulf", "الخليج", "مجلس التعاون"),
    "Middle East": ("middle east", "mena", "الشرق الأوسط", "الشرق الاوسط"),
    "Global": ("global", "worldwide", "عالمي", "عالمية"),
}
_ASSET_TERMS = {
    "web": ("web", "website", "ويب", "موقع"),
    "rest_api": ("rest api", "rest", "api", "واجهة برمجة"),
    "graphql": ("graphql", "graph ql"),
    "authentication_authorization": (
        "authentication",
        "authorization",
        "auth",
        "المصادقة",
        "التفويض",
    ),
}
_SECTOR_TERMS = {
    "e_commerce": ("e-commerce", "ecommerce", "commerce", "التجارة الإلكترونية"),
    "local_saas_cloud": ("saas", "cloud", "سحابي", "برمجيات كخدمة"),
    "fintech_payments": ("fintech", "payments", "مدفوعات", "تقنية مالية"),
    "telecommunications": ("telecom", "اتصالات"),
    "digital_health": ("health", "healthcare", "صحي", "صحة"),
}
_COMPETITION_TERMS = {
    "low": ("low competition", "low-competition", "قليلة المنافسة", "منخفضة المنافسة"),
    "medium": ("medium competition", "متوسطة المنافسة"),
    "high": ("high competition", "عالية المنافسة", "مرتفعة المنافسة"),
    "unknown": ("unknown competition", "منافسة غير معروفة"),
}


def parse_opportunity_query(query):
    if not isinstance(query, str) or len(query) > 1000:
        raise ValueError("وصف البحث غير صالح أو أطول من الحد المسموح.")
    normalized = _normalize(query)
    result = {
        "regions": _matched_values(normalized, _REGION_TERMS),
        "asset_types": _matched_values(normalized, _ASSET_TERMS),
        "sectors": _matched_values(normalized, _SECTOR_TERMS),
        "competition": _matched_values(normalized, _COMPETITION_TERMS),
        "text": query.strip(),
        "unresolved": [],
    }
    if result["competition"] and result["competition"][0] != "unknown":
        result["unresolved"].append(
            "شرط المنافسة لا يمكن التحقق منه دون بيانات موثوقة من المصدر."
        )
    if result["regions"]:
        result["unresolved"].append(
            "المنطقة لا تُطابق إلا إذا أعادها المصدر صراحةً."
        )
    if result["asset_types"]:
        result["unresolved"].append(
            "نوع الأصل لا يُستخدم للتصفية إلا إذا أعاده المصدر صراحةً."
        )
    if result["sectors"]:
        result["unresolved"].append(
            "القطاع لا يُستخدم للتصفية إلا إذا أعاده المصدر صراحةً."
        )
    return result


def filter_candidate_summaries(candidates, query):
    parsed = parse_opportunity_query(query)
    free_text = _free_text(parsed)
    if not free_text:
        return list(candidates), parsed
    terms = [term for term in free_text.split() if len(term) > 1]
    matched = []
    for candidate in candidates:
        searchable = _normalize(
            "{} {}".format(candidate.get("name", ""), candidate.get("handle", ""))
        )
        if all(term in searchable for term in terms):
            matched.append(candidate)
    return matched, parsed


def _matched_values(normalized, catalogue):
    matches = []
    for value, terms in catalogue.items():
        if any(_normalize(term) in normalized for term in terms):
            matches.append(value)
    return matches


def _free_text(parsed):
    normalized = _normalize(parsed["text"])
    catalogues = (_REGION_TERMS, _ASSET_TERMS, _SECTOR_TERMS, _COMPETITION_TERMS)
    aliases = sorted(
        {
            _normalize(alias)
            for catalogue in catalogues
            for values in catalogue.values()
            for alias in values
        },
        key=len,
        reverse=True,
    )
    for alias in aliases:
        normalized = normalized.replace(alias, " ")
    stop_words = {
        "i",
        "want",
        "find",
        "program",
        "programs",
        "please",
        "the",
        "with",
        "and",
        "for",
        "اريد",
        "ابغى",
        "ارغب",
        "ابحث",
        "برامج",
        "برنامج",
        "عن",
        "في",
        "من",
        "لديها",
    }
    return " ".join(token for token in normalized.split() if token not in stop_words)


def _normalize(value):
    value = unicodedata.normalize("NFKC", value or "").casefold()
    value = re.sub(r"[\u064B-\u065F\u0670]", "", value)
    value = value.replace("أ", "ا").replace("إ", "ا").replace("آ", "ا")
    return re.sub(r"\s+", " ", value).strip()
