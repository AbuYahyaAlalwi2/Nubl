import urllib.parse
from datetime import datetime, timezone

from core.integrations.errors import IntegrationAPIError
from core.integrations.http import ReadOnlyAPIClient
from core.integrations.models import ImportedProgram, IntegrationDefinition

API_ROOT = "https://api.intigriti.com"
API_PREFIX = "/external/researcher"
API_VERSION = "1.0.0"
PAGE_SIZE = 500
MAX_PAGE_COUNT = 1000
MAX_PROGRAM_COUNT = PAGE_SIZE * MAX_PAGE_COUNT

_DOMAIN_TYPES = {
    1: "URL",
    2: "Android",
    3: "iOS",
    4: "IP range",
    5: "Device",
    6: "Other",
    7: "Wildcard",
}


class IntigritiAPIClient:
    def __init__(
        self,
        api_token,
        *,
        timeout=15,
        max_retries=2,
        opener=None,
        sleeper=None,
    ):
        token = str(api_token or "").strip()
        if not token:
            raise ValueError(
                "An Intigriti researcher personal access token is required."
            )
        options = {
            "base_url": API_ROOT,
            "provider": "Intigriti Researcher API",
            "headers": {
                "Accept": "application/json",
                "Authorization": "Bearer " + token,
                "User-Agent": "Nubl-Integration-Hub/1.0",
            },
            "timeout": timeout,
            "max_retries": max_retries,
        }
        if opener is not None:
            options["opener"] = opener
        if sleeper is not None:
            options["sleeper"] = sleeper
        self._client = ReadOnlyAPIClient(**options)

    def test_connection(self):
        payload = self._get("/v1/programs", {"limit": 1, "offset": 0})
        self._page_parts(payload)
        return True

    def list_programs(self):
        return self._list_records("/v1/programs")

    def list_activities(self):
        return self._list_records("/v1/programs/activities")

    def get_program(self, program_id):
        return self._get(
            "/v1/programs/{}".format(urllib.parse.quote(str(program_id), safe=""))
        )

    def _list_records(self, path):
        records = []
        offset = 0
        for _ in range(MAX_PAGE_COUNT):
            payload = self._get(path, {"limit": PAGE_SIZE, "offset": offset})
            page_records, total = self._page_parts(payload)
            records.extend(page_records)
            if len(records) > MAX_PROGRAM_COUNT:
                raise IntegrationAPIError(
                    "pagination_limit",
                    "Intigriti returned more records than Nubl can safely import.",
                )
            if len(records) >= total:
                return records
            if not page_records:
                raise IntegrationAPIError(
                    "invalid_response",
                    "Intigriti returned an empty page before the result set ended.",
                )
            offset += len(page_records)
        raise IntegrationAPIError(
            "pagination_limit",
            "The Intigriti result set exceeded the supported page limit.",
        )

    @staticmethod
    def _page_parts(payload):
        if not isinstance(payload, dict) or not isinstance(
            payload.get("records"), list
        ):
            raise IntegrationAPIError(
                "invalid_response", "Intigriti returned an invalid paginated response."
            )
        total = payload.get("maxCount")
        if (
            not isinstance(total, int)
            or isinstance(total, bool)
            or total < 0
            or any(not isinstance(item, dict) for item in payload["records"])
        ):
            raise IntegrationAPIError(
                "invalid_response", "Intigriti returned invalid pagination metadata."
            )
        return payload["records"], total

    def _get(self, path, params=None):
        try:
            payload = self._client.get(API_PREFIX + path, params)
        except IntegrationAPIError as error:
            if error.status == 403:
                raise IntegrationAPIError(
                    "permission_or_rate_limit",
                    "Intigriti returned 403: the researcher may need program access or "
                    "to accept its terms, or the documented read-rate limit may have "
                    "been reached. No automatic retry was made.",
                    status=403,
                ) from None
            raise
        if not isinstance(payload, dict):
            raise IntegrationAPIError(
                "invalid_response", "Intigriti returned an invalid resource."
            )
        return payload


class IntigritiConnector:
    integration_id = "intigriti"

    def __init__(self, client_factory=IntigritiAPIClient):
        self._client_factory = client_factory

    def definition(self):
        return IntegrationDefinition(
            integration_id=self.integration_id,
            name="Intigriti",
            category="Bug Bounty Platforms",
            description="Researcher API Beta للقراءة فقط: البرامج والنشاط والنطاقات المتاحة.",
            capabilities=("programs", "activities", "domains", "rules of engagement"),
            permissions=("قراءة بيانات الباحث والبرامج المتاحة له",),
            logo_text="I",
            authentication="Researcher Personal Access Token عبر Bearer",
            limitations=(
                "Researcher API v1.0 ما زال Beta؛ لا يستخدم Company API.",
                "قد يتطلب 403 قبول شروط البرنامج؛ وقد يعني أيضاً بلوغ حد 600 طلب قراءة لكل 5 دقائق.",
                "توثيق Configuration يذكر Basic Auth خلاف Authentication وSwagger اللذين يحددان Bearer؛ يستخدم Nubl Bearer.",
            ),
        )

    def test_connection(self, _account, api_token):
        return self._client_factory(api_token).test_connection()

    def available_programs(self, _account, api_token):
        client = self._client_factory(api_token)
        summaries = []
        for record in client.list_programs():
            external_id = record.get("id")
            handle = record.get("handle")
            if not isinstance(external_id, str) or not external_id.strip():
                raise IntegrationAPIError(
                    "invalid_response", "Intigriti returned a program without an ID."
                )
            if not isinstance(handle, str) or not handle.strip():
                raise IntegrationAPIError(
                    "invalid_response",
                    "Intigriti returned a program without a program handle.",
                )
            summaries.append(
                {
                    "external_program_id": external_id,
                    "handle": handle,
                    "name": record.get("name") or handle,
                    "program_url": self._program_url(record, handle),
                }
            )
        return summaries

    def sync_programs(
        self,
        _account,
        api_token,
        *,
        previous_programs=None,
        selected_program_id=None,
    ):
        client = self._client_factory(api_token)
        previous_programs = previous_programs or {}
        listed = client.list_programs()
        records_by_id = {}
        for record in listed:
            external_id = record.get("id")
            handle = record.get("handle")
            if not isinstance(external_id, str) or not external_id.strip():
                raise IntegrationAPIError(
                    "invalid_response", "Intigriti returned a program without an ID."
                )
            if not isinstance(handle, str) or not handle.strip():
                raise IntegrationAPIError(
                    "invalid_response",
                    "Intigriti returned a program without a program handle.",
                )
            records_by_id[external_id] = record

        if selected_program_id is not None:
            selected_program_id = str(selected_program_id)
            selected_record = records_by_id.get(selected_program_id)
            if selected_record is None:
                raise IntegrationAPIError(
                    "resource_unavailable",
                    "The selected Intigriti program is no longer available.",
                )
            records_by_id = {selected_program_id: selected_record}

        activities_by_program = {}
        warnings = []
        try:
            activities = client.list_activities()
        except IntegrationAPIError as error:
            if error.code == "permission_or_rate_limit":
                raise
            if error.code != "resource_unavailable":
                raise
            activities = []
            warnings.append(
                {
                    "code": error.code,
                    "message": "Program activities are unavailable; program versions "
                    "remain sourced from the current detail response.",
                }
            )
        for activity in activities:
            program_id = activity.get("programId")
            if isinstance(program_id, str) and program_id in records_by_id:
                activities_by_program.setdefault(program_id, []).append(activity)

        imported = []
        seen_ids = set(records_by_id)
        for external_id, record in records_by_id.items():
            previous = previous_programs.get(external_id) or {}
            try:
                detail = client.get_program(external_id)
            except IntegrationAPIError as error:
                if error.code not in (
                    "permission_or_rate_limit",
                    "resource_unavailable",
                ):
                    raise
                warnings.append(
                    {
                        "code": error.code,
                        "message": f"Program details unavailable for {record['handle']}.",
                    }
                )
                imported.append(
                    self._unavailable_program(external_id, record, previous)
                )
                continue
            program = self._normalize_program(
                external_id,
                record,
                detail,
                previous,
                activities_by_program.get(external_id, []),
            )
            if program.scope_status == "unavailable":
                warnings.append(
                    {
                        "code": "scope_unavailable",
                        "message": f"Intigriti did not return a verifiable scope for {record['handle']}.",
                    }
                )
            imported.append(program)

        for external_id, previous in previous_programs.items():
            if selected_program_id is not None:
                break
            external_id = str(external_id)
            if external_id in seen_ids:
                continue
            handle = previous.get("handle")
            if not isinstance(handle, str) or not handle:
                raise IntegrationAPIError(
                    "invalid_response",
                    "A cached Intigriti program has no identifier for access verification.",
                )
            try:
                detail = client.get_program(external_id)
            except IntegrationAPIError as error:
                if error.code in (
                    "permission_or_rate_limit",
                    "resource_unavailable",
                ):
                    warnings.append(
                        {
                            "code": error.code,
                            "message": f"Cached program access unavailable for {handle}.",
                        }
                    )
                    imported.append(
                        self._unavailable_program(external_id, previous, previous)
                    )
                    seen_ids.add(external_id)
                    continue
                raise
            if not isinstance(detail, dict) or str(detail.get("id")) != external_id:
                raise IntegrationAPIError(
                    "invalid_response", "Intigriti returned mismatched program details."
                )
            program = self._normalize_program(external_id, detail, detail, previous, [])
            if program.scope_status == "unavailable":
                warnings.append(
                    {
                        "code": "scope_unavailable",
                        "message": f"Intigriti did not return a verifiable scope for {handle}.",
                    }
                )
            imported.append(program)
            seen_ids.add(external_id)
        return imported, warnings, seen_ids

    def _normalize_program(self, external_id, overview, detail, previous, activities):
        if not isinstance(detail, dict) or str(detail.get("id")) != external_id:
            raise IntegrationAPIError(
                "invalid_response", "Intigriti returned mismatched program details."
            )
        handle = detail.get("handle")
        if not isinstance(handle, str) or not handle.strip():
            raise IntegrationAPIError(
                "invalid_response", "Intigriti returned a program without a handle."
            )
        name = detail.get("name")
        if not isinstance(name, str) or not name.strip():
            name = overview.get("name") or handle

        domains_version = detail.get("domains")
        domains = (
            domains_version.get("content")
            if isinstance(domains_version, dict)
            else None
        )
        prior_scope = {
            "in_scope_assets": previous.get("in_scope_assets", []),
            "out_of_scope_assets": previous.get("out_of_scope_assets", []),
            "unknown_scope_assets": previous.get(
                "unknown_scope_assets", previous.get("unclassified_assets", [])
            ),
            "scope_exclusions": previous.get("scope_exclusions", []),
            "unsupported_assets": previous.get("unsupported_assets", []),
            "scope_type": previous.get("scope_type", "unknown"),
        }
        if not isinstance(domains, list) or any(
            not isinstance(domain, dict) for domain in domains
        ):
            in_scope = prior_scope["in_scope_assets"]
            out_of_scope = prior_scope["out_of_scope_assets"]
            unknown_scope = prior_scope["unknown_scope_assets"]
            scope_exclusions = prior_scope["scope_exclusions"]
            unsupported = prior_scope["unsupported_assets"]
            scope_type = prior_scope["scope_type"]
            scope_status = "unavailable"
            scope_coverage = {
                "in_scope": "unavailable",
                "out_of_scope": "unavailable",
                "scope_exclusions": "not_exposed",
                "unsupported_assets": "not_exposed",
            }
        else:
            in_scope = []
            out_of_scope = []
            unknown_scope = []
            for domain in domains:
                endpoint = domain.get("endpoint")
                if not isinstance(endpoint, str) or not endpoint.strip():
                    unknown_scope.append(
                        {
                            "raw_scope_record": domain,
                            "source_record_id": str(domain.get("id") or ""),
                        }
                    )
                    continue
                tier = domain.get("tier")
                tier_id = tier.get("id") if isinstance(tier, dict) else None
                tier_name = tier.get("value") if isinstance(tier, dict) else None
                normalized = {
                    "asset_identifier": endpoint.strip(),
                    "asset_type": self._domain_type(domain.get("type")),
                    "domain_tier": tier_name or "",
                    "source_record_id": str(domain.get("id") or external_id),
                    "description": domain.get("description") or "",
                }
                if tier_id == 5 or (
                    isinstance(tier_name, str)
                    and tier_name.strip().casefold() == "out of scope"
                ):
                    out_of_scope.append(normalized)
                elif tier_id in (1, 2, 3, 4) or (
                    isinstance(tier_name, str)
                    and tier_name.strip().casefold()
                    in ("no bounty", "tier 1", "tier 2", "tier 3")
                ):
                    in_scope.append(normalized)
                else:
                    unknown_scope.append(normalized)
            scope_exclusions = []
            unsupported = []
            scope_type = "structured"
            scope_status = "available"
            scope_coverage = {
                "in_scope": "available",
                "out_of_scope": "available",
                "scope_exclusions": "not_exposed",
                "unsupported_assets": "not_exposed",
            }
            if unknown_scope:
                scope_coverage["in_scope"] = "partial"

        rules_version = detail.get("rulesOfEngagement")
        rules_content = (
            rules_version.get("content") if isinstance(rules_version, dict) else None
        )
        if not isinstance(rules_content, dict):
            rules_content = {}
        policy = rules_content.get("description")
        if not isinstance(policy, str):
            policy = ""
        restrictions = []
        safe_harbour = rules_content.get("safeHarbour")
        if isinstance(safe_harbour, bool):
            restrictions.append({"type": "safe_harbour", "value": safe_harbour})
        testing_requirements = rules_content.get("testingRequirements")
        if isinstance(testing_requirements, dict):
            restrictions.append(
                {"type": "testing_requirements", "value": testing_requirements}
            )
        for key in ("status", "type", "confidentialityLevel", "following"):
            if key in detail:
                restrictions.append({"type": key, "value": detail[key]})

        rewards = {}
        for key in ("minBounty", "maxBounty"):
            if key in overview:
                rewards[key] = overview[key]
        program_url = self._program_url(detail, handle)
        domain_version_id = (
            domains_version.get("id") if isinstance(domains_version, dict) else None
        )
        rules_version_id = (
            rules_version.get("id") if isinstance(rules_version, dict) else None
        )
        provenance = {
            "source": "Intigriti Researcher API",
            "api_version": API_VERSION,
            "read_only": True,
            "program": {
                "endpoint": "GET /v1/programs/{programId}",
                "source_record_id": external_id,
            },
            "domains": {
                "endpoint": "GET /v1/programs/{programId}",
                "source_record_id": str(domain_version_id or external_id),
                "version_created_at": (
                    domains_version.get("createdAt")
                    if isinstance(domains_version, dict)
                    else None
                ),
            },
            "rules_of_engagement": {
                "endpoint": "GET /v1/programs/{programId}",
                "source_record_id": str(rules_version_id or external_id),
                "version_created_at": (
                    rules_version.get("createdAt")
                    if isinstance(rules_version, dict)
                    else None
                ),
            },
            "activities": {
                "endpoint": "GET /v1/programs/activities",
                "records": activities,
            },
        }
        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=external_id,
            handle=handle,
            name=name,
            program_url=program_url,
            policy=policy,
            in_scope_assets=in_scope,
            out_of_scope_assets=out_of_scope,
            scope_exclusions=scope_exclusions,
            unsupported_assets=unsupported,
            unknown_scope_assets=unknown_scope,
            unclassified_assets=unknown_scope,
            scope_coverage=scope_coverage,
            scope_type=scope_type,
            restrictions=restrictions,
            rewards=rewards,
            platform_metadata={
                key: detail[key]
                for key in (
                    "status",
                    "type",
                    "confidentialityLevel",
                    "following",
                    "industry",
                )
                if key in detail
            },
            last_synced_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017 - Python 3.10 support
            data_provenance=provenance,
            access_status="available",
            scope_status=scope_status,
        )

    @staticmethod
    def _domain_type(value):
        if isinstance(value, dict):
            type_id = value.get("id")
            if isinstance(type_id, int) and not isinstance(type_id, bool):
                return _DOMAIN_TYPES.get(type_id, value.get("value") or "unknown")
            return value.get("value") or "unknown"
        return "unknown"

    @staticmethod
    def _program_url(record, handle):
        web_links = record.get("webLinks")
        program_url = (
            web_links.get("detail")
            if isinstance(web_links, dict) and isinstance(web_links.get("detail"), str)
            else ""
        )
        if not program_url.startswith("https://app.intigriti.com/"):
            return "https://app.intigriti.com/researcher/programs/{}".format(
                urllib.parse.quote(handle, safe="")
            )
        return program_url

    def _unavailable_program(self, external_id, record, previous):
        handle = record.get("handle") or external_id
        name = record.get("name") or handle
        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=external_id,
            handle=str(handle),
            name=str(name),
            program_url="https://app.intigriti.com/researcher/programs/{}".format(
                urllib.parse.quote(str(handle), safe="")
            ),
            policy=previous.get("policy", ""),
            in_scope_assets=previous.get("in_scope_assets", []),
            out_of_scope_assets=previous.get("out_of_scope_assets", []),
            scope_exclusions=previous.get("scope_exclusions", []),
            unsupported_assets=previous.get("unsupported_assets", []),
            unknown_scope_assets=previous.get(
                "unknown_scope_assets", previous.get("unclassified_assets", [])
            ),
            unclassified_assets=previous.get(
                "unknown_scope_assets", previous.get("unclassified_assets", [])
            ),
            scope_coverage={
                "in_scope": "unavailable",
                "out_of_scope": "unavailable",
                "scope_exclusions": "not_exposed",
                "unsupported_assets": "not_exposed",
            },
            scope_type=previous.get("scope_type", "unknown"),
            restrictions=previous.get("restrictions", []),
            rewards=previous.get("reward_information", {}),
            last_synced_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017 - Python 3.10 support
            data_provenance={
                "source": "Intigriti Researcher API",
                "api_version": API_VERSION,
                "read_only": True,
                "program": {
                    "endpoint": "GET /v1/programs",
                    "source_record_id": external_id,
                },
            },
            access_status="unavailable",
            scope_status="unavailable",
        )
