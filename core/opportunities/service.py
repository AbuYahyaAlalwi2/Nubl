from datetime import UTC, datetime

from core.integrations.service import IntegrationOperationError
from core.opportunities.constitution import (
    DEFAULT_PROFILE_ID,
    assess_candidate,
    validate_profile,
)
from core.opportunities.discovery import filter_candidate_summaries
from core.opportunities.repository import OpportunityRepository

MAX_DISCOVERY_RESULTS = 5_000


class OpportunityService:
    """Local opportunity discovery backed by registered read-only integrations."""

    def __init__(self, database, integration_services):
        self.db = database
        self.repository = OpportunityRepository(database)
        self.integration_services = dict(integration_services or {})

    def overview(self, integration_id=None, profile_id=None):
        profile = (
            self.repository.profile(profile_id)
            if profile_id
            else self.repository.active_profile()
        )
        if profile is None:
            raise ValueError("ملف دستور الفرص غير موجود.")
        candidates = self.repository.candidates(integration_id)
        services = self._selected_services(integration_id)
        imported = []
        imported_by_key = {}
        for connector_id, service in services.items():
            for row in service.programs():
                imported.append(_safe_imported_program(row))
                imported_by_key[
                    (connector_id, str(row["external_program_id"]))
                ] = row

        results = []
        for candidate in candidates:
            row = imported_by_key.get(
                (candidate["integration_id"], candidate["external_program_id"])
            )
            details = row.get("content", {}) if row else {}
            assessed_candidate = {
                **candidate,
                "details": details,
                "last_synced_at": details.get("last_synced_at", ""),
                "criterion_signals": _derive_signals(
                    candidate,
                    details,
                    profile["config"],
                ),
            }
            assessment = assess_candidate(assessed_candidate, profile["config"])
            self.repository.save_assessment(
                candidate["id"],
                profile["profile_id"],
                profile["version"],
                assessment,
            )
            results.append(
                {
                    "candidate": _safe_candidate(candidate),
                    "assessment": assessment,
                    "details": _safe_program_details(details) if details else None,
                }
            )
        results.sort(key=_rank_key)
        return {
            "profile": _safe_profile(profile),
            "profiles": [
                _safe_profile(item) for item in self.repository.profiles()
            ],
            "results": results,
            "imported_programs": imported,
        }

    def profiles(self):
        profiles = self.repository.profiles()
        active = next((item for item in profiles if item["is_active"]), profiles[0])
        safe_profiles = [_safe_profile(item) for item in profiles]
        return {
            "profile": next(
                item for item in safe_profiles if item["profile_id"] == active["profile_id"]
            ),
            "profiles": safe_profiles,
        }

    def discover(self, integration_id, query="", mode="manual"):
        service = self._service(integration_id)
        _require_verified_connection(service)
        if mode not in {"manual", "smart"}:
            raise ValueError("وضع الاختيار غير مدعوم.")
        summaries = service.available_programs()
        if not isinstance(summaries, list) or len(summaries) > MAX_DISCOVERY_RESULTS:
            raise IntegrationOperationError(
                "invalid_response", "قائمة البرامج الواردة غير صالحة أو أكبر من الحد."
            )

        now = datetime.now(UTC).isoformat(timespec="seconds")
        seen_ids = set()
        saved = []
        for summary in summaries:
            if not isinstance(summary, dict):
                raise IntegrationOperationError(
                    "invalid_response", "تعذر التحقق من سجل برنامج وارد."
                )
            external_id = str(summary.get("external_program_id") or "").strip()
            if not external_id or external_id in seen_ids:
                continue
            seen_ids.add(external_id)
            provenance = {
                "source": "researcher API",
                "retrieval_method": "connector.available_programs",
                "source_record_id": external_id,
                "collected_at": now,
                "confidence": "high",
            }
            saved.append(
                self.repository.save_candidate(
                    integration_id,
                    summary,
                    provenance,
                    access_status="available",
                )
            )
        self.repository.mark_unseen_candidates_unavailable(
            integration_id,
            seen_ids,
        )
        query_results, interpretation = filter_candidate_summaries(saved, query)
        if mode == "smart":
            # Smart mode never upgrades missing evidence to a positive score.
            query_results = sorted(query_results, key=_rank_key)
        profile = self.repository.active_profile()
        results = []
        for candidate in query_results:
            assessment = assess_candidate(
                {
                    **candidate,
                    "criterion_signals": _derive_signals(
                        candidate,
                        {},
                        profile["config"],
                    ),
                },
                profile["config"],
            )
            self.repository.save_assessment(
                candidate["id"],
                profile["profile_id"],
                profile["version"],
                assessment,
            )
            results.append(
                {
                    "candidate": _safe_candidate(candidate),
                    "assessment": assessment,
                    "details": None,
                }
            )
        self.db.record_audit(
            "opportunity_discovery",
            "integration",
            None,
            f"{integration_id}:mode={mode}:count={len(saved)}",
        )
        return {
            "integration_id": integration_id,
            "mode": mode,
            "available_count": len(saved),
            "matched_count": len(results),
            "query_interpretation": interpretation,
            "results": results,
        }

    def import_selected(self, integration_id, external_program_id):
        service = self._service(integration_id)
        _require_verified_connection(service)
        external_program_id = str(external_program_id or "").strip()
        if not external_program_id or len(external_program_id) > 200:
            raise IntegrationOperationError(
                "program_selection_required", "اختر برنامجاً واحداً من القائمة."
            )
        result = service.sync_selected_program(external_program_id)
        imported = service.repository.latest_program(
            integration_id,
            external_program_id,
        )
        if imported is None:
            raise IntegrationOperationError(
                "invalid_response", "لم تُحفظ تفاصيل البرنامج بعد المزامنة."
            )
        return {
            "result": result,
            "program": _safe_imported_program(imported),
        }

    def save_profile(self, profile_id, config):
        config = validate_profile(config)
        return _safe_profile(
            self.repository.save_profile(
                profile_id or DEFAULT_PROFILE_ID,
                config,
                activate=True,
                created_by="user",
            )
        )

    def restore_profile(self, profile_id, version):
        return _safe_profile(
            self.repository.restore_profile(
                profile_id,
                version,
                created_by="user_restore",
            )
        )

    def activate_profile(self, profile_id):
        return _safe_profile(self.repository.activate_profile(profile_id))

    def _service(self, integration_id):
        if not isinstance(integration_id, str) or integration_id not in self.integration_services:
            raise IntegrationOperationError(
                "integration_unavailable", "مصدر البرامج غير متاح في Nubl."
            )
        return self.integration_services[integration_id]

    def _selected_services(self, integration_id):
        if integration_id is None:
            return self.integration_services
        return {integration_id: self._service(integration_id)}


def _require_verified_connection(service):
    connection = service.status() or {}
    if connection.get("status") == "connected" and connection.get("last_test_at"):
        return
    code = connection.get("last_error_code") or "connection_not_verified"
    messages = {
        "authentication_failed": "رفضت المنصة بيانات الاعتماد؛ أعد الربط واختبر الاتصال.",
        "permission_denied": "الحساب لا يملك صلاحية قراءة البرامج المطلوبة.",
        "rate_limited": "بلغت المنصة حد الطلبات؛ انتظر قبل المحاولة.",
        "timeout": "انتهت مهلة الاتصال بالمنصة.",
        "network_unavailable": "تعذر الاتصال بالمنصة.",
        "credential_missing": "بيانات الاعتماد غير موجودة؛ أعد ربط الحساب.",
    }
    message = messages.get(
        code,
        "اختبر اتصال الحساب من واجهة Nubl قبل جلب البرامج.",
    )
    raise IntegrationOperationError(code, message)


def _derive_signals(candidate, details, profile):
    signals = {}
    if candidate.get("access_status") == "available":
        signals["ease"] = {
            "criterion": "ease",
            "score": 100,
            "source": "researcher API accessible-program list",
            "collected_at": candidate.get("last_seen_at", ""),
            "confidence": "medium",
        }

    scope_assets = details.get("in_scope_assets") or []
    if scope_assets:
        asset_types = {
            str(item.get("asset_type", "")).strip().casefold()
            for item in scope_assets
            if isinstance(item, dict) and item.get("asset_type")
        }
        recognized = {
            "domain": "web",
            "url": "web",
            "web": "web",
            "website": "web",
            "api": "rest_api",
            "rest api": "rest_api",
            "rest_api": "rest_api",
            "graphql": "graphql",
        }
        mapped = [recognized[item] for item in asset_types if item in recognized]
        if mapped and len(mapped) == len(asset_types):
            preferred = set(profile.get("asset_types", []))
            matching = sum(item in preferred for item in mapped)
            signals["scope_fit"] = {
                "criterion": "scope_fit",
                "score": round(100 * matching / len(mapped), 2),
                "source": "program scope asset_type fields",
                "collected_at": details.get("last_synced_at", ""),
                "confidence": "medium",
            }

    policy = details.get("policy")
    if (
        isinstance(policy, str)
        and policy.strip()
        and details.get("scope_status") == "available"
    ):
        unresolved = (
            details.get("unknown_scope_assets")
            or details.get("unclassified_assets")
            or []
        )
        signals["authorization_clarity"] = {
            "criterion": "authorization_clarity",
            "score": 60 if unresolved else 100,
            "source": "program policy and scope API fields",
            "collected_at": details.get("last_synced_at", ""),
            "confidence": "medium" if unresolved else "high",
        }

    updated_at = (
        details.get("platform_metadata", {}).get("updated_at")
        or details.get("last_synced_at")
    )
    if isinstance(updated_at, str) and updated_at:
        try:
            normalized_timestamp = (
                updated_at[:-1] + "+00:00"
                if updated_at.endswith("Z")
                else updated_at
            )
            updated = datetime.fromisoformat(normalized_timestamp)
            if updated.tzinfo is not None:
                age = datetime.now(UTC) - updated.astimezone(UTC)
                if age.total_seconds() >= 0:
                    freshness_score = max(0, 100 - (age.days // 30) * 20)
                    signals["freshness"] = {
                        "criterion": "freshness",
                        "score": freshness_score,
                        "source": "platform updated_at or latest successful sync timestamp",
                        "collected_at": updated_at,
                        "confidence": "medium",
                    }
        except (ValueError, OverflowError):
            pass

    summary = candidate.get("summary")
    summary_signals = (
        summary.get("criterion_signals", {}) if isinstance(summary, dict) else {}
    )
    detail_signals = details.get("criterion_signals", {})
    if not isinstance(detail_signals, dict):
        detail_signals = {}
    for key in ("competition", "novelty", "rewards"):
        explicit = detail_signals.get(key) or summary_signals.get(key)
        if isinstance(explicit, dict):
            signals[key] = explicit
    return signals


def _safe_profile(profile):
    return {
        "profile_id": profile["profile_id"],
        "name": profile["name"],
        "version": profile.get("version", profile.get("active_version")),
        "is_active": bool(profile["is_active"]),
        "config": profile["config"],
        "config_sha256": profile["config_sha256"],
    }


def _safe_candidate(candidate):
    return {
        "id": candidate["id"],
        "integration_id": candidate["integration_id"],
        "external_program_id": candidate["external_program_id"],
        "source_record_id": candidate["source_record_id"],
        "handle": candidate["handle"],
        "name": candidate["name"],
        "program_url": candidate["program_url"],
        "access_status": candidate["access_status"],
        "summary": candidate["summary"],
        "provenance": candidate["provenance"],
        "last_seen_at": candidate["last_seen_at"],
    }


def _safe_imported_program(program):
    content = program.get("content", {})
    return {
        "id": program.get("id"),
        "integration_id": program.get("integration_id"),
        "external_program_id": program.get("external_program_id"),
        "source_record_id": program.get("source_record_id"),
        "local_program_id": program.get("local_program_id"),
        "name": program.get("name"),
        "handle": program.get("handle"),
        "program_url": program.get("program_url"),
        "scope_status": program.get("scope_status"),
        "access_status": program.get("access_status"),
        "last_synced_at": program.get("last_synced_at"),
        "content": _safe_program_details(content),
    }


def _safe_program_details(content):
    allowed = (
        "policy",
        "in_scope_assets",
        "out_of_scope_assets",
        "scope_exclusions",
        "unsupported_assets",
        "unknown_scope_assets",
        "unclassified_assets",
        "scope_coverage",
        "scope_type",
        "restrictions",
        "reward_information",
        "platform_metadata",
        "last_synced_at",
        "data_provenance",
        "access_status",
        "scope_status",
    )
    return {key: content.get(key) for key in allowed if key in content}


def _rank_key(item):
    assessment = item.get("assessment", {})
    score_interval = assessment.get("score_interval") or [0, 0]
    eligibility = assessment.get("eligibility", {}).get("status")
    return (
        eligibility == "excluded_unavailable",
        -(score_interval[0] or 0),
        -(assessment.get("coverage_percent") or 0),
        str(item.get("candidate", {}).get("name", "")).casefold(),
    )
