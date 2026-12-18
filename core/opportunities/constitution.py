import copy
import ipaddress
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

DEFAULT_PROFILE_ID = "saudi-web-api"
CRITERIA = (
    "competition",
    "scope_fit",
    "novelty",
    "authorization_clarity",
    "rewards",
    "ease",
    "freshness",
)
SCOPE_SYNC_MAX_AGE = timedelta(hours=24)

_ASSET_TYPE_ALIASES = {
    "api": "rest_api",
    "rest": "rest_api",
    "rest_api": "rest_api",
    "graphql_api": "graphql",
    "web_app": "web",
    "web_application": "web",
    "website": "web",
}
_PROFILE_TYPE_ALIASES = {
    "domain": "web",
    "subdomain": "web",
    "url": "web",
    "website": "web",
    "web_app": "web",
    "web_application": "web",
    "api": "rest_api",
    "rest": "rest_api",
    "graphql_api": "graphql",
}


def default_profile():
    return {
        "name": "Saudi Web & API Opportunities — v1",
        "weights": {
            "competition": 25,
            "scope_fit": 20,
            "novelty": 15,
            "authorization_clarity": 15,
            "rewards": 10,
            "ease": 10,
            "freshness": 5,
        },
        "region_order": [
            "Saudi Arabia",
            "GCC",
            "Middle East",
            "Global",
        ],
        "asset_types": [
            "web",
            "rest_api",
            "graphql",
            "authentication_authorization",
            "account_management",
            "business_logic",
            "integrations",
        ],
        "sectors": [
            "e_commerce",
            "local_saas_cloud",
            "fintech_payments",
            "telecommunications",
            "digital_health",
        ],
        "competition_levels": ["low", "medium", "high", "unknown"],
    }


def validate_profile(value):
    if not isinstance(value, dict):
        raise TypeError("ملف دستور الفرص غير صالح.")
    profile = copy.deepcopy(value)
    name = profile.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
        raise ValueError("اسم ملف الدستور مطلوب وألا يتجاوز 120 محرفاً.")

    weights = profile.get("weights")
    if not isinstance(weights, dict) or set(weights) != set(CRITERIA):
        raise ValueError("أوزان الدستور لا تطابق المعايير المدعومة.")
    for criterion, weight in weights.items():
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise TypeError(f"وزن المعيار {criterion} غير صالح.")
        if weight < 0 or weight > 100:
            raise ValueError(f"وزن المعيار {criterion} يجب أن يكون بين 0 و100.")
    if round(sum(weights.values()), 6) != 100:
        raise ValueError("يجب أن يكون مجموع أوزان الدستور 100.")

    for field in ("region_order", "asset_types", "sectors", "competition_levels"):
        items = profile.get(field)
        if (
            not isinstance(items, list)
            or any(not isinstance(item, str) or not item.strip() for item in items)
            or len(items) > 50
            or len(set(items)) != len(items)
        ):
            raise ValueError(f"قائمة {field} غير صالحة.")
        profile[field] = [item.strip() for item in items]
    profile["name"] = name.strip()
    return profile


def classify_asset_type(asset_type, identifier=""):
    """Classify source-declared types first; infer only basic address syntax."""
    if isinstance(asset_type, str) and asset_type.strip():
        normalized = _normalize_asset_type(asset_type)
        return _ASSET_TYPE_ALIASES.get(normalized, normalized), "source"

    value = identifier.strip() if isinstance(identifier, str) else ""
    if not value:
        return "unknown", "unknown"
    if value.startswith("*."):
        return "subdomain", "identifier"

    if value.lower().startswith(("http://", "https://")):
        try:
            host = urlsplit(value).hostname or ""
        except ValueError:
            return "unknown", "unknown"
    else:
        host = value
    if not host:
        return "unknown", "unknown"
    if "/" in host:
        try:
            ipaddress.ip_network(host, strict=False)
            return "cidr", "identifier"
        except ValueError:
            return "unknown", "unknown"
    try:
        ipaddress.ip_address(host)
        return "ip", "identifier"
    except ValueError:
        pass
    if "." in host and not any(character.isspace() for character in host):
        return "domain", "identifier"
    return "unknown", "unknown"


def scope_sync_is_fresh(last_synced_at, *, now=None):
    if not isinstance(last_synced_at, str) or not last_synced_at.strip():
        return False
    value = last_synced_at.strip()
    value = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        synced_at = datetime.fromisoformat(value)
    except ValueError:
        return False
    if synced_at.tzinfo is None:
        return False
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    age = current.astimezone(UTC) - synced_at.astimezone(UTC)
    return timedelta(0) <= age <= SCOPE_SYNC_MAX_AGE


def assess_asset_review(asset, profile, *, now=None):
    """Rank only fresh, verified assets by source-backed type fit."""
    profile = validate_profile(profile)
    classified_type, type_source = classify_asset_type(
        asset.get("asset_type"), asset.get("asset_identifier", "")
    )
    normalized_type = _normalize_asset_type(classified_type)
    profile_type = _PROFILE_TYPE_ALIASES.get(normalized_type, normalized_type)
    configured_types = {
        _PROFILE_TYPE_ALIASES.get(_normalize_asset_type(item), _normalize_asset_type(item))
        for item in profile["asset_types"]
    }
    matched_type = profile_type if profile_type in configured_types else None
    verification = asset.get("scope_verification_status", "unverified")
    fresh = scope_sync_is_fresh(asset.get("last_synced_at"), now=now)

    if verification == "blocked":
        status = "blocked"
    elif verification == "stale" or (verification == "verified" and not fresh):
        status = "stale"
    elif verification != "verified":
        status = "unverified"
    elif matched_type:
        status = "recommended"
    else:
        status = "not_prioritized"

    priority = None
    if status == "recommended":
        priority = "high" if matched_type in {
            "rest_api",
            "graphql",
            "authentication_authorization",
            "account_management",
            "business_logic",
            "integrations",
        } else "medium"

    return {
        "status": status,
        "eligible_for_local_review": verification == "verified" and fresh,
        "priority": priority,
        "confidence": (
            "high"
            if status == "recommended" and type_source == "source"
            else "medium"
            if status == "recommended"
            else "unknown"
        ),
        "classified_asset_type": classified_type,
        "matched_constitution_type": matched_type,
        "rationale": (
            "asset_type_matches_active_constitution"
            if status == "recommended"
            else "asset_type_not_in_active_constitution"
            if status == "not_prioritized"
            else f"scope_{status}"
        ),
        "research_potential": (
            "asset_category_only" if status == "recommended" else "not_assessed"
        ),
        "scan_authorization_status": "not_granted",
    }


def _normalize_asset_type(value):
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def assess_candidate(candidate, profile, *, now=None):
    """Score only evidence-backed signals; absent data remains explicitly unknown."""
    profile = validate_profile(profile)
    summary = candidate.get("summary") or candidate
    details = candidate.get("details") or {}
    provenance = candidate.get("provenance") or details.get("data_provenance") or {}
    signals = {}
    unknown = {}
    evidence = {}

    explicit = candidate.get("criterion_signals") or {}
    for criterion in CRITERIA:
        signal = explicit.get(criterion)
        score = _validated_signal_score(signal, criterion)
        if score is None:
            unknown[criterion] = _unknown_reason(criterion, candidate, details)
        else:
            signals[criterion] = score
            evidence[criterion] = {
                "source": signal["source"][:200],
                "collected_at": signal["collected_at"][:64],
                "confidence": signal["confidence"],
            }
            if criterion == "competition":
                evidence[criterion]["competition_metrics"] = {
                    key: signal["competition_metrics"][key]
                    for key in ("participants", "active_researchers", "reported_band")
                    if key in signal["competition_metrics"]
                }

    weights = profile["weights"]
    known_points = sum(weights[key] * value / 100 for key, value in signals.items())
    unknown_weight = sum(weights[key] for key in unknown)
    complete = not unknown
    return {
        "score": round(known_points, 2) if complete else None,
        "score_interval": [
            round(known_points, 2),
            round(known_points + unknown_weight, 2),
        ],
        "score_status": "complete" if complete else "incomplete",
        "coverage_percent": round(sum(weights[key] for key in signals), 2),
        "criterion_scores": signals,
        "criterion_evidence": evidence,
        "competition_confidence": evidence.get("competition", {}).get(
            "confidence", "unknown"
        ),
        "unknown_criteria": unknown,
        "eligibility": _eligibility(candidate, details),
        "data_provenance": provenance,
        "source_program": {
            "platform": candidate.get("integration_id")
            or summary.get("integration_id", ""),
            "external_program_id": candidate.get("external_program_id")
            or summary.get("external_program_id", ""),
            "name": candidate.get("name") or summary.get("name", ""),
            "program_url": candidate.get("program_url")
            or summary.get("program_url", ""),
        },
        "assessed_at": _utc_now(now),
    }


def _validated_signal_score(signal, criterion):
    if not isinstance(signal, dict):
        return None
    if signal.get("criterion") != criterion:
        return None
    score = signal.get("score")
    source = signal.get("source")
    collected_at = signal.get("collected_at")
    confidence = signal.get("confidence")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not 0 <= score <= 100
        or not isinstance(source, str)
        or not source.strip()
        or not isinstance(collected_at, str)
        or not collected_at.strip()
        or confidence not in {"low", "medium", "high"}
    ):
        return None
    collected_at = collected_at.strip()
    normalized_timestamp = (
        collected_at[:-1] + "+00:00"
        if collected_at.endswith("Z")
        else collected_at
    )
    try:
        collected = datetime.fromisoformat(normalized_timestamp)
    except ValueError:
        return None
    if collected.tzinfo is None or collected > datetime.now(UTC) + timedelta(minutes=5):
        return None
    if signal.get("criterion") == "competition":
        competition = signal.get("competition_metrics")
        if not isinstance(competition, dict):
            return None
        has_count = any(
            isinstance(competition.get(key), (int, float))
            and not isinstance(competition.get(key), bool)
            and competition[key] >= 0
            for key in ("participants", "active_researchers")
        )
        has_band = isinstance(competition.get("reported_band"), str) and bool(
            competition["reported_band"].strip()
        )
        if not (has_count or has_band):
            return None
        if signal.get("derived_from_reports_only") is True:
            return None
    return float(score)


def _unknown_reason(criterion, candidate, details):
    if criterion == "competition":
        return "لم تتوفر بيانات منافسة موثوقة منفصلة عن عدد التقارير."
    if criterion == "scope_fit" and not details.get("in_scope_assets"):
        return "لم تُجلب تفاصيل النطاق لهذا البرنامج بعد."
    if criterion == "authorization_clarity" and not details.get("policy"):
        return "لم تُتحقق السياسة أو لم تُجلب بعد."
    if criterion == "freshness" and not (
        candidate.get("last_synced_at") or details.get("last_synced_at")
    ):
        return "لا يوجد وقت جمع موثق للبيانات."
    return "لا توجد إشارة موثقة كافية لهذا المعيار."


def _eligibility(candidate, details):
    access = candidate.get("access_status", details.get("access_status", "unknown"))
    scope_status = details.get("scope_status", "unknown")
    policy = details.get("policy", "")
    in_scope = details.get("in_scope_assets") or []
    unknown_scope = (
        details.get("unknown_scope_assets")
        or details.get("unclassified_assets")
        or []
    )
    if access == "unavailable":
        status = "excluded_unavailable"
        reason = "لم يعد البرنامج متاحاً لهذا الحساب."
    elif scope_status == "unavailable":
        status = "needs_review"
        reason = "تعذر التحقق من النطاق؛ لا يمكن اعتباره مؤهلاً."
    elif not policy or not in_scope or scope_status != "available" or unknown_scope:
        status = "needs_details"
        reason = "يلزم التحقق من السياسة والنطاق والحقول غير المصنفة."
    else:
        status = "requires_human_authorization"
        reason = "بيانات المصدر متاحة، لكن يلزم اعتماد محلي بشري مستقل."
    return {
        "status": status,
        "reason": reason,
        "scan_authorized": False,
    }


def _utc_now(value=None):
    if value is None:
        value = datetime.now(UTC)
    if isinstance(value, str):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds")
