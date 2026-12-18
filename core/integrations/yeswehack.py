import urllib.parse
from datetime import datetime, timezone

from core.integrations.errors import IntegrationAPIError
from core.integrations.http import ReadOnlyAPIClient
from core.integrations.models import ImportedProgram, IntegrationDefinition

API_ROOT = "https://api.yeswehack.com"
API_VERSION = "25.36.0"
PAGE_SIZE = 100
MAX_PAGE_COUNT = 1000


class YesWeHackAPIClient:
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
            raise ValueError("A YesWeHack personal access token is required.")
        options = {
            "base_url": API_ROOT,
            "provider": "YesWeHack",
            "headers": {
                "Accept": "application/json",
                "X-AUTH-TOKEN": token,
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
        payload = self._get(
            "/programs",
            {
                "page": 1,
                "resultsPerPage": 1,
                "filter[visibility]": "all",
            },
        )
        self._list_parts(payload)
        return True

    def list_programs(self):
        programs = []
        expected_page = 1
        for _ in range(MAX_PAGE_COUNT):
            payload = self._get(
                "/programs",
                {
                    "page": expected_page,
                    "resultsPerPage": PAGE_SIZE,
                    "filter[visibility]": "all",
                },
            )
            records, page, page_count = self._list_parts(payload)
            if page != expected_page:
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned a non-advancing page."
                )
            programs.extend(records)
            if len(programs) > MAX_PAGE_COUNT * PAGE_SIZE:
                raise IntegrationAPIError(
                    "pagination_limit",
                    "YesWeHack returned more programs than Nubl can safely import.",
                )
            if page >= page_count:
                return programs
            expected_page = page + 1
        raise IntegrationAPIError(
            "pagination_limit",
            "The YesWeHack program list exceeded the supported page limit.",
        )

    def get_program(self, slug_or_id):
        return self._get(
            "/programs/{}".format(urllib.parse.quote(str(slug_or_id), safe=""))
        )

    def get_program_scopes(self, slug):
        return self._get(
            "/programs/{}/scopes".format(urllib.parse.quote(str(slug), safe=""))
        )

    def _get(self, path, params=None):
        payload = self._client.get(path, params)
        if not isinstance(payload, dict):
            raise IntegrationAPIError(
                "invalid_response", "YesWeHack returned an invalid resource."
            )
        return payload

    @staticmethod
    def _list_parts(payload):
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise IntegrationAPIError(
                "invalid_response", "YesWeHack returned an invalid program list."
            )
        for item in payload["items"]:
            if not isinstance(item, dict):
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned an invalid program record."
                )
        page = payload.get("page")
        page_count = payload.get("nb_pages")
        if (
            not isinstance(page, int)
            or isinstance(page, bool)
            or page < 1
            or not isinstance(page_count, int)
            or isinstance(page_count, bool)
            or page_count < page
        ):
            raise IntegrationAPIError(
                "invalid_response", "YesWeHack returned invalid pagination metadata."
            )
        return payload["items"], page, page_count


class YesWeHackConnector:
    integration_id = "yeswehack"

    def __init__(self, client_factory=YesWeHackAPIClient):
        self._client_factory = client_factory

    def definition(self):
        return IntegrationDefinition(
            integration_id=self.integration_id,
            name="YesWeHack",
            category="Bug Bounty Platforms",
            description="استيراد البرامج والنطاقات والسياسات التي يسمح بها دور الحساب.",
            capabilities=("programs", "scopes", "rules", "rewards"),
            permissions=("قراءة البرامج والنطاقات المتاحة للدور فقط",),
            logo_text="YWH",
            authentication="Personal Access Token عبر X-AUTH-TOKEN",
            limitations=(
                "إنشاء PAT يتطلب دوراً مخولاً ونطاق برامج محدداً؛ API Apps يتطلب تفعيل CSM/الدعم.",
                "تستخدم هذه النسخة PAT فقط؛ لا تنشئ تقارير أو تعدّل البرامج.",
            ),
        )

    def test_connection(self, _account, api_token):
        return self._client_factory(api_token).test_connection()

    def available_programs(self, _account, api_token):
        client = self._client_factory(api_token)
        summaries = []
        for record in client.list_programs():
            external_id = record.get("pid")
            slug = record.get("slug")
            title = record.get("title")
            if (
                not isinstance(external_id, (str, int))
                or not str(external_id).strip()
                or not isinstance(slug, str)
                or not slug.strip()
            ):
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned an invalid program summary."
                )
            summaries.append(
                {
                    "external_program_id": str(external_id),
                    "handle": slug,
                    "name": title.strip() if isinstance(title, str) and title.strip() else slug,
                    "program_url": "https://yeswehack.com/programs/{}".format(
                        urllib.parse.quote(slug, safe="")
                    ),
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
            external_id = record.get("pid")
            slug = record.get("slug")
            if not isinstance(external_id, (str, int)) or not str(external_id).strip():
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned a program without a PID."
                )
            if not isinstance(slug, str) or not slug.strip():
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned a program without a slug."
                )
            records_by_id[str(external_id)] = record

        if selected_program_id is not None:
            selected_program_id = str(selected_program_id)
            selected_record = records_by_id.get(selected_program_id)
            if selected_record is None:
                raise IntegrationAPIError(
                    "resource_unavailable",
                    "The selected YesWeHack program is no longer available.",
                )
            records_by_id = {selected_program_id: selected_record}

        seen_ids = set(records_by_id)
        imported = []
        warnings = []
        for external_id, record in records_by_id.items():
            imported.append(
                self._import_program(
                    client,
                    external_id,
                    record,
                    previous_programs.get(external_id) or {},
                    warnings,
                )
            )

        for external_id, previous in previous_programs.items():
            if selected_program_id is not None:
                break
            external_id = str(external_id)
            if external_id in seen_ids:
                continue
            slug = previous.get("handle")
            if not isinstance(slug, str) or not slug:
                raise IntegrationAPIError(
                    "invalid_response",
                    "A cached YesWeHack program has no identifier for access verification.",
                )
            try:
                detail = client.get_program(slug)
            except IntegrationAPIError as error:
                if error.code == "resource_unavailable":
                    continue
                raise
            if not isinstance(detail, dict) or str(detail.get("pid")) != external_id:
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned mismatched program details."
                )
            seen_ids.add(external_id)
            imported.append(
                self._normalize_program(
                    external_id,
                    detail,
                    previous,
                    warnings,
                    scopes_payload=None,
                )
            )
        return imported, warnings, seen_ids

    def _import_program(self, client, external_id, list_record, previous, warnings):
        slug = list_record["slug"]
        try:
            detail = client.get_program(slug)
        except IntegrationAPIError as error:
            if error.code not in ("permission_denied", "resource_unavailable"):
                raise
            warnings.append(
                {
                    "code": error.code,
                    "message": f"Program details are unavailable for {slug}.",
                }
            )
            return self._unavailable_program(external_id, list_record, previous)
        try:
            scopes_payload = client.get_program_scopes(slug)
        except IntegrationAPIError as error:
            if error.code not in ("permission_denied", "resource_unavailable"):
                raise
            warnings.append(
                {
                    "code": error.code,
                    "message": f"Program scope is unavailable for {slug}.",
                }
            )
            scopes_payload = None
        return self._normalize_program(
            external_id,
            detail,
            previous,
            warnings,
            scopes_payload=scopes_payload,
        )

    def _normalize_program(
        self, external_id, detail, previous, warnings, *, scopes_payload
    ):
        if not isinstance(detail, dict) or str(detail.get("pid")) != external_id:
            raise IntegrationAPIError(
                "invalid_response", "YesWeHack returned mismatched program details."
            )
        slug = detail.get("slug")
        title = detail.get("title")
        if not isinstance(slug, str) or not slug.strip():
            raise IntegrationAPIError(
                "invalid_response", "YesWeHack returned a program without a slug."
            )
        if not isinstance(title, str) or not title.strip():
            title = slug
        provenance = {
            "source": "YesWeHack API",
            "api_version": API_VERSION,
            "read_only": True,
            "program": {
                "endpoint": "GET /programs/{slugOrPid}",
                "source_record_id": str(detail.get("id") or external_id),
            },
        }
        metadata = {
            key: detail[key]
            for key in (
                "status",
                "type",
                "public",
                "vdp",
                "bounty",
                "has_history",
                "last_program_version",
                "attachments",
            )
            if key in detail
        }
        policy = detail.get("rules")
        if not isinstance(policy, str):
            policy = ""
        restrictions = []
        for key in (
            "qualifying_vulnerability",
            "non_qualifying_vulnerability",
            "account_access",
            "user_agent",
            "restricted_ips",
        ):
            if key in detail and detail[key] not in (None, "", []):
                restrictions.append({"type": key, "value": detail[key]})
        rewards = {
            key: detail[key]
            for key in (
                "bounty",
                "gift",
                "bounty_reward_min",
                "bounty_reward_max",
                "reward_grid_default",
                "reward_grid_very_low",
                "reward_grid_low",
                "reward_grid_medium",
                "reward_grid_high",
                "reward_grid_critical",
                "disclose_bounty_min_reward",
                "disclose_bounty_average_reward",
                "disclose_bounty_max_reward",
            )
            if key in detail
        }
        prior_scope = {
            "in_scope_assets": previous.get("in_scope_assets", []),
            "out_of_scope_assets": previous.get("out_of_scope_assets", []),
            "scope_exclusions": previous.get("scope_exclusions", []),
            "unsupported_assets": previous.get("unsupported_assets", []),
            "unknown_scope_assets": previous.get(
                "unknown_scope_assets", previous.get("unclassified_assets", [])
            ),
            "unclassified_assets": previous.get(
                "unknown_scope_assets", previous.get("unclassified_assets", [])
            ),
            "scope_type": previous.get("scope_type", "unknown"),
            "scope_coverage": previous.get("scope_coverage", {}),
        }
        detail_scopes = detail.get("scopes")
        detail_out_of_scope = detail.get("out_of_scope")
        if (
            scopes_payload is None
            or not isinstance(scopes_payload.get("items"), list)
            or not isinstance(detail_scopes, list)
            or not isinstance(detail_out_of_scope, list)
        ):
            scope_status = "unavailable"
            scope_coverage = {
                "in_scope": "unavailable",
                "out_of_scope": "unavailable",
                "scope_exclusions": "not_exposed",
                "unsupported_assets": "not_exposed",
            }
            in_scope = prior_scope["in_scope_assets"]
            out_scope = prior_scope["out_of_scope_assets"]
            unknown = prior_scope["unknown_scope_assets"]
            scope_type = prior_scope["scope_type"]
            warnings.append(
                {
                    "code": "scope_unavailable",
                    "message": f"Scope classification is incomplete for {slug}.",
                }
            )
        else:
            api_scopes = scopes_payload["items"]
            if any(not isinstance(item, dict) for item in api_scopes + detail_scopes):
                raise IntegrationAPIError(
                    "invalid_response", "YesWeHack returned an invalid scope record."
                )
            detail_by_value = {}
            for item in detail_scopes:
                value = item.get("asset_value")
                if isinstance(value, str) and value.strip():
                    detail_by_value[value.strip().casefold()] = item
            in_scope = []
            unknown = []
            for item in api_scopes:
                value = item.get("asset_value")
                if not isinstance(value, str) or not value.strip():
                    unknown.append(
                        {
                            "raw_scope_record": item,
                            "source_record_id": str(item.get("id") or ""),
                        }
                    )
                    continue
                identifier = value.strip()
                detail_record = detail_by_value.get(identifier.casefold())
                normalized = {
                    "asset_identifier": identifier,
                    "asset_type": item.get("scope_type_name")
                    or item.get("scope_type")
                    or "unknown",
                    "scope_type": item.get("scope_type") or "",
                    "scope_type_name": item.get("scope_type_name") or "",
                    "scope": item.get("scope") or "",
                    "source_record_id": str(
                        item.get("id") or (detail_record or {}).get("id") or external_id
                    ),
                }
                if detail_record is None:
                    unknown.append(normalized)
                else:
                    in_scope.append(normalized)
            out_scope = []
            for value in detail_out_of_scope:
                if not isinstance(value, str) or not value.strip():
                    raise IntegrationAPIError(
                        "invalid_response",
                        "YesWeHack returned an invalid out-of-scope asset.",
                    )
                out_scope.append(
                    {
                        "asset_identifier": value.strip(),
                        "asset_type": "unknown",
                        "source_record_id": external_id,
                    }
                )
            scope_status = "available"
            scope_type = "structured"
            scope_coverage = {
                "in_scope": "available",
                "out_of_scope": "available",
                "scope_exclusions": "not_exposed",
                "unsupported_assets": "not_exposed",
            }
            provenance["scopes"] = {
                "endpoint": "GET /programs/{slug}/scopes",
                "source_record_ids": [
                    str(item["id"]) for item in api_scopes if item.get("id")
                ],
            }
            provenance["out_of_scope"] = {
                "endpoint": "GET /programs/{slugOrPid}",
                "source_record_id": str(detail.get("id") or external_id),
            }

        provenance["policy"] = {
            "endpoint": "GET /programs/{slugOrPid}",
            "source_record_id": str(detail.get("id") or external_id),
        }
        if any(item.get("source_record_id") == external_id for item in unknown):
            scope_coverage["in_scope"] = "partial"
        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=str(detail.get("id") or external_id),
            handle=slug,
            name=title,
            program_url="https://yeswehack.com/programs/{}".format(
                urllib.parse.quote(slug, safe="")
            ),
            policy=policy,
            in_scope_assets=in_scope,
            out_of_scope_assets=out_scope,
            scope_exclusions=[],
            unsupported_assets=[],
            unknown_scope_assets=unknown,
            unclassified_assets=unknown,
            scope_coverage=scope_coverage,
            scope_type=scope_type,
            restrictions=restrictions,
            rewards=rewards,
            platform_metadata=metadata,
            last_synced_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017 - Python 3.10 support
            data_provenance=provenance,
            access_status="available",
            scope_status=scope_status,
        )

    def _unavailable_program(self, external_id, record, previous):
        slug = record.get("slug") or external_id
        name = record.get("title") or slug
        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=external_id,
            handle=str(slug),
            name=str(name),
            program_url="https://yeswehack.com/programs/{}".format(
                urllib.parse.quote(str(slug), safe="")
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
                "source": "YesWeHack API",
                "api_version": API_VERSION,
                "read_only": True,
                "program": {
                    "endpoint": "GET /programs",
                    "source_record_id": external_id,
                },
            },
            access_status="unavailable",
            scope_status="unavailable",
        )
