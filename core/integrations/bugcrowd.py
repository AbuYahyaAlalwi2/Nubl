import urllib.parse
from datetime import datetime, timezone

from core.integrations.errors import IntegrationAPIError
from core.integrations.http import ReadOnlyAPIClient
from core.integrations.models import ImportedProgram, IntegrationDefinition

API_ROOTS = {
    "us": "https://hacker-api.bugcrowd.com",
    "eu": "https://hacker-api.eu.bugcrowd.net",
}
PAGE_SIZE = 100
MAX_PAGE_COUNT = 1000


class BugcrowdAPIClient:
    def __init__(
        self,
        region,
        api_token,
        *,
        timeout=15,
        max_retries=2,
        opener=None,
        sleeper=None,
    ):
        region = str(region or "").strip().lower()
        if region not in API_ROOTS:
            raise ValueError("Bugcrowd region must be 'us' or 'eu'.")
        token = str(api_token or "").strip()
        if not token.startswith("Token "):
            raise ValueError(
                "Enter the complete Bugcrowd Authorization value beginning with 'Token '."
            )
        options = {
            "base_url": API_ROOTS[region],
            "provider": "Bugcrowd",
            "headers": {
                "Accept": "application/json",
                "Authorization": token,
                "User-Agent": "Nubl-Integration-Hub/1.0",
            },
            "timeout": timeout,
            "max_retries": max_retries,
        }
        if opener is not None:
            options["opener"] = opener
        if sleeper is not None:
            options["sleeper"] = sleeper
        self.region = region
        self._client = ReadOnlyAPIClient(**options)

    def test_connection(self):
        payload = self._get("/v1/engagements", {"limit": 1, "offset": 0})
        self._collection_parts(payload)
        return True

    def list_engagements(self):
        return self._collection("/v1/engagements")

    def get_engagement(self, engagement_id):
        return self._get(
            "/v1/engagements/{}".format(
                urllib.parse.quote(str(engagement_id), safe="")
            )
        )

    def get_scope(self, engagement_id):
        return self._get(
            "/v1/engagements/{}/scope".format(
                urllib.parse.quote(str(engagement_id), safe="")
            )
        )

    def get_brief(self, engagement_id):
        return self._get(
            "/v1/engagements/{}/brief".format(
                urllib.parse.quote(str(engagement_id), safe="")
            )
        )

    def list_brief_versions(self, engagement_id):
        path = "/v1/engagements/{}/brief/versions".format(
            urllib.parse.quote(str(engagement_id), safe="")
        )
        return self._collection(path, default_limit=25)

    def list_announcements(self, engagement_id):
        path = "/v1/engagements/{}/announcements".format(
            urllib.parse.quote(str(engagement_id), safe="")
        )
        return self._collection(path, default_limit=20)

    def _collection(self, path, *, default_limit=PAGE_SIZE):
        records = []
        offset = 0
        for _page in range(MAX_PAGE_COUNT):
            payload = self._get(path, {"limit": default_limit, "offset": offset})
            page_records, pagination = self._collection_parts(payload)
            records.extend(page_records)
            if len(records) > MAX_PAGE_COUNT * PAGE_SIZE:
                raise IntegrationAPIError(
                    "pagination_limit",
                    "Bugcrowd returned more records than Nubl can safely import.",
                )
            has_more = pagination["has_more"]
            if not has_more:
                return records
            if not page_records:
                raise IntegrationAPIError(
                    "invalid_response",
                    "Bugcrowd pagination did not advance to the next page.",
                )
            offset += len(page_records)
        raise IntegrationAPIError(
            "pagination_limit",
            "The Bugcrowd collection exceeded the supported pagination limit.",
        )

    @staticmethod
    def _collection_parts(payload):
        if not isinstance(payload, dict):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid collection."
            )
        records = payload.get("data")
        pagination = payload.get("pagination")
        if (
            not isinstance(records, list)
            or not isinstance(pagination, dict)
            or not isinstance(pagination.get("has_more"), bool)
        ):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid collection."
            )
        if any(not isinstance(record, dict) for record in records):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid record."
            )
        return records, pagination

    def _get(self, path, params=None):
        result = self._client.get(path, params)
        if not isinstance(result, dict):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid resource."
            )
        return result


class BugcrowdConnector:
    integration_id = "bugcrowd"

    def __init__(self, client_factory=BugcrowdAPIClient):
        self._client_factory = client_factory

    def definition(self):
        return IntegrationDefinition(
            integration_id=self.integration_id,
            name="Bugcrowd",
            category="Bug Bounty Platforms",
            description="قراءة البرامج والنطاقات والملخصات المنشورة المتاحة للحساب.",
            capabilities=(
                "engagements",
                "scope",
                "brief",
                "brief versions",
                "announcements",
            ),
            permissions=("read:engagement_list",),
            logo_text="BC",
        )

    def test_connection(self, region, api_token):
        return self._client_factory(region, api_token).test_connection()

    def available_programs(self, region, api_token):
        client = self._client_factory(region, api_token)
        summaries = []
        for record in client.list_engagements():
            external_id = record.get("id")
            attributes = self._attributes(record)
            if not external_id:
                raise IntegrationAPIError(
                    "invalid_response", "Bugcrowd returned an engagement without an ID."
                )
            code = attributes.get("code") or str(external_id)
            summaries.append(
                {
                    "external_program_id": str(external_id),
                    "handle": str(code),
                    "name": str(attributes.get("name") or code),
                    "program_url": "https://bugcrowd.com/engagements/{}".format(
                        urllib.parse.quote(str(code), safe="")
                    ),
                }
            )
        return summaries

    def sync_programs(
        self,
        region,
        api_token,
        *,
        previous_programs=None,
        selected_program_id=None,
    ):
        client = self._client_factory(region, api_token)
        previous_programs = previous_programs or {}
        listed = client.list_engagements()
        by_id = {}
        for record in listed:
            external_id = record.get("id")
            if not external_id:
                raise IntegrationAPIError(
                    "invalid_response", "Bugcrowd returned an engagement without an ID."
                )
            by_id[str(external_id)] = record

        if selected_program_id is not None:
            selected_program_id = str(selected_program_id)
            selected_record = by_id.get(selected_program_id)
            if selected_record is None:
                raise IntegrationAPIError(
                    "resource_unavailable",
                    "The selected Bugcrowd engagement is no longer available.",
                )
            by_id = {selected_program_id: selected_record}

        seen_ids = set(by_id)
        warnings = []
        imported = []
        for external_id, record in by_id.items():
            imported.append(
                self._import_engagement(
                    client,
                    external_id,
                    record,
                    previous_programs.get(external_id) or {},
                    warnings,
                )
            )

        # The list endpoint omits non-active engagements, so verify cached IDs
        # before treating their absence as revoked access.
        for external_id, previous in previous_programs.items():
            if selected_program_id is not None:
                break
            external_id = str(external_id)
            if external_id in seen_ids:
                continue
            try:
                detail = client.get_engagement(external_id)
            except IntegrationAPIError as error:
                if error.code == "resource_unavailable":
                    continue
                raise
            resource = detail.get("data")
            if not isinstance(resource, dict):
                raise IntegrationAPIError(
                    "invalid_response", "Bugcrowd returned invalid engagement details."
                )
            seen_ids.add(external_id)
            imported.append(
                self._import_engagement(
                    client,
                    external_id,
                    resource,
                    previous,
                    warnings,
                    detail_payload=detail,
                )
            )
        return imported, warnings, seen_ids

    def _import_engagement(
        self,
        client,
        external_id,
        listed_record,
        previous,
        warnings,
        *,
        detail_payload=None,
    ):
        if detail_payload is None:
            try:
                detail_payload = client.get_engagement(external_id)
            except IntegrationAPIError as error:
                if error.code not in ("permission_denied", "resource_unavailable"):
                    raise
                warnings.append(
                    {
                        "code": error.code,
                        "message": f"Engagement details are unavailable for {external_id}.",
                    }
                )
                return self._unavailable_program(external_id, listed_record, previous)

        detail = detail_payload.get("data")
        if not isinstance(detail, dict) or str(detail.get("id")) != external_id:
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned invalid engagement details."
            )
        attributes = self._attributes(detail)
        listed_attributes = self._attributes(listed_record)
        code = attributes.get("code") or listed_attributes.get("code") or external_id
        name = attributes.get("name") or listed_attributes.get("name") or code
        program_url = "https://bugcrowd.com/engagements/{}".format(
            urllib.parse.quote(str(code), safe="")
        )
        provenance = {
            "source": "Bugcrowd Hacker API",
            "read_only": True,
            "region": client.region,
            "program": {
                "endpoint": "GET /v1/engagements/{id}",
                "source_record_id": external_id,
            },
        }
        platform_metadata = {"engagement": detail}
        rewards = {}
        scope_status = "unavailable"
        access_status = "available"
        scope_coverage = {
            "in_scope": "unavailable",
            "out_of_scope": "unavailable",
            "scope_exclusions": "unavailable",
            "unsupported_assets": "not_exposed",
        }
        in_scope = previous.get("in_scope_assets", [])
        out_scope = previous.get("out_of_scope_assets", [])
        scope_exclusions = previous.get("scope_exclusions", [])
        unsupported = previous.get("unsupported_assets", [])
        unknown = previous.get("unknown_scope_assets", previous.get("unclassified_assets", []))
        restrictions = previous.get("restrictions", [])
        scope_type = previous.get("scope_type", "unknown")
        policy = previous.get("policy", "")
        try:
            scope = client.get_scope(external_id)
            in_records = scope.get("in_scope")
            out_records = scope.get("out_of_scope")
            exclusion_records = scope.get("vrt_exclusions")
            if not all(
                isinstance(items, list)
                for items in (in_records, out_records, exclusion_records)
            ):
                raise IntegrationAPIError(
                    "invalid_response", "Bugcrowd returned incomplete scope data."
                )
            if self._contains_redaction(in_records + out_records):
                warnings.append(
                    {
                        "code": "scope_redacted",
                        "message": f"Scope values are redacted for engagement {external_id}.",
                    }
                )
                scope_coverage = {
                    "in_scope": "unavailable",
                    "out_of_scope": "unavailable",
                    "scope_exclusions": "unavailable",
                    "unsupported_assets": "not_exposed",
                }
            else:
                in_scope = [self._scope_asset(item, external_id) for item in in_records]
                out_scope = [
                    self._out_of_scope_asset(item, external_id) for item in out_records
                ]
                scope_exclusions = [
                    self._scope_exclusion(item, external_id)
                    for item in exclusion_records
                ]
                unknown = []
                unsupported = []
                scope_type = "structured"
                scope_status = "available"
                scope_coverage = {
                    "in_scope": "available",
                    "out_of_scope": "available",
                    "scope_exclusions": "available",
                    "unsupported_assets": "not_exposed",
                }
                provenance["scope"] = {
                    "endpoint": "GET /v1/engagements/{id}/scope",
                    "source_record_ids": [
                        str(item["id"])
                        for item in in_records
                        if isinstance(item, dict) and item.get("id")
                    ],
                    "vrt_version": scope.get("vrt_version"),
                    "last_updated_at": scope.get("last_updated_at"),
                }
                rewards = scope.get("reward_range") or {}
        except IntegrationAPIError as error:
            if error.code not in ("permission_denied", "resource_unavailable"):
                raise
            warnings.append(
                {
                    "code": error.code,
                    "message": f"Scope is unavailable for engagement {external_id}.",
                }
            )

        try:
            brief = client.get_brief(external_id)
            brief = self._unwrap_optional(brief, "brief")
            if brief:
                policy = "\n\n".join(
                    value.strip()
                    for value in (
                        brief.get("description"),
                        brief.get("targets_overview"),
                        brief.get("additional_information"),
                    )
                    if isinstance(value, str) and value.strip()
                )
                platform_metadata["brief"] = brief
                provenance["brief"] = {
                    "endpoint": "GET /v1/engagements/{id}/brief",
                    "source_record_id": str(brief.get("version_id") or ""),
                }
                if not rewards and brief.get("reward_range"):
                    rewards = brief["reward_range"]
        except IntegrationAPIError as error:
            if error.code not in ("permission_denied", "resource_unavailable"):
                raise
            warnings.append(
                {
                    "code": error.code,
                    "message": f"Brief is unavailable for engagement {external_id}.",
                }
            )

        for collection_name, getter in (
            ("brief_versions", client.list_brief_versions),
            ("announcements", client.list_announcements),
        ):
            try:
                records = getter(external_id)
                platform_metadata[collection_name] = records
                provenance[collection_name] = {
                    "endpoint": (
                        "GET /v1/engagements/{id}/brief/versions"
                        if collection_name == "brief_versions"
                        else "GET /v1/engagements/{id}/announcements"
                    ),
                    "source_record_ids": [
                        str(item["id"])
                        for item in records
                        if isinstance(item, dict) and item.get("id")
                    ],
                }
            except IntegrationAPIError as error:
                if error.code not in ("permission_denied", "resource_unavailable"):
                    raise
                warnings.append(
                    {
                        "code": error.code,
                        "message": f"{collection_name} are unavailable for engagement {external_id}.",
                    }
                )

        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=external_id,
            handle=str(code),
            name=str(name),
            program_url=program_url,
            policy=policy,
            in_scope_assets=in_scope,
            out_of_scope_assets=out_scope,
            scope_exclusions=scope_exclusions,
            unsupported_assets=unsupported,
            unknown_scope_assets=unknown,
            unclassified_assets=unknown,
            scope_coverage=scope_coverage,
            scope_type=scope_type,
            restrictions=restrictions,
            rewards=rewards,
            platform_metadata=platform_metadata,
            last_synced_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017 - Python 3.10 support
            data_provenance=provenance,
            access_status=access_status,
            scope_status=scope_status,
        )

    def _unavailable_program(self, external_id, record, previous):
        attrs = self._attributes(record)
        code = attrs.get("code") or external_id
        name = attrs.get("name") or code
        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=external_id,
            handle=str(code),
            name=str(name),
            program_url="https://bugcrowd.com/engagements/{}".format(
                urllib.parse.quote(str(code), safe="")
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
                "scope_exclusions": "unavailable",
                "unsupported_assets": "not_exposed",
            },
            scope_type=previous.get("scope_type", "unknown"),
            restrictions=previous.get("restrictions", []),
            rewards=previous.get("reward_information", {}),
            last_synced_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017 - Python 3.10 support
            data_provenance={
                "source": "Bugcrowd Hacker API",
                "read_only": True,
                "program": {
                    "endpoint": "GET /v1/engagements",
                    "source_record_id": external_id,
                },
            },
            access_status="unavailable",
            scope_status="unavailable",
        )

    @staticmethod
    def _attributes(record):
        if not isinstance(record, dict):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid engagement."
            )
        attributes = record.get("attributes")
        if not isinstance(attributes, dict):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned invalid engagement attributes."
            )
        return attributes

    @staticmethod
    def _scope_asset(record, engagement_id):
        if not isinstance(record, dict) or not record.get("id"):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an in-scope target without an ID."
            )
        value = record.get("value")
        if not isinstance(value, str) or not value.strip():
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an in-scope target without a value."
            )
        return {
            "asset_identifier": value.strip(),
            "asset_type": record.get("type") or "unknown",
            "description": record.get("description") or "",
            "target_group_name": record.get("target_group_name") or "",
            "target_group_description": record.get("target_group_description") or "",
            "categories": record.get("categories") or [],
            "reward_range": record.get("reward_range"),
            "source_record_id": str(record["id"]),
            "engagement_id": engagement_id,
        }

    @staticmethod
    def _out_of_scope_asset(record, engagement_id):
        if not isinstance(record, dict):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid out-of-scope target."
            )
        value = record.get("value")
        if not isinstance(value, str) or not value.strip():
            raise IntegrationAPIError(
                "invalid_response",
                "Bugcrowd returned an out-of-scope target without a value.",
            )
        return {
            "asset_identifier": value.strip(),
            "asset_type": record.get("type") or "unknown",
            "reason": record.get("reason") or "",
            "source_record_id": str(record.get("id") or ""),
            "engagement_id": engagement_id,
        }

    @staticmethod
    def _scope_exclusion(record, engagement_id):
        if not isinstance(record, dict) or not record.get("id"):
            raise IntegrationAPIError(
                "invalid_response", "Bugcrowd returned an invalid VRT exclusion."
            )
        return {
            "exclusion_type": record.get("exclusion_type") or "unknown",
            "vrt_ids": record.get("vrt_ids") or [],
            "all_targets": record.get("all_targets"),
            "targets": record.get("targets") or [],
            "target_groups": record.get("target_groups") or [],
            "notes": record.get("notes") or "",
            "source_record_id": str(record["id"]),
            "engagement_id": engagement_id,
        }

    @classmethod
    def _contains_redaction(cls, records):
        for record in records:
            if not isinstance(record, dict):
                raise IntegrationAPIError(
                    "invalid_response", "Bugcrowd returned an invalid scope target."
                )
            if str(record.get("value") or "").strip().upper() == "REDACTED":
                return True
        return False

    @staticmethod
    def _unwrap_optional(payload, resource):
        if not isinstance(payload, dict):
            raise IntegrationAPIError(
                "invalid_response", f"Bugcrowd returned an invalid {resource}."
            )
        return payload
