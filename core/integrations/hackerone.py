import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from core.integrations.errors import IntegrationAPIError
from core.integrations.models import ImportedProgram

API_ROOT = "https://api.hackerone.com/v1"
PAGE_SIZE = 100
MAX_PAGE_COUNT = 100
MAX_CURSOR_PAGE_COUNT = 1000
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_RETRY_DELAY = 60


class HackerOneAPIError(IntegrationAPIError):
    def __init__(self, code, message, *, status=None):
        super().__init__(code, message, status=status)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class HackerOneAPIClient:
    def __init__(
        self,
        username,
        api_token,
        *,
        timeout=15,
        max_retries=2,
        opener=None,
        sleeper=time.sleep,
    ):
        account_name = (
            username.strip()
            if isinstance(username, str)
            else ""
        )
        token = api_token.strip() if isinstance(api_token, str) else ""
        if not account_name or not token:
            raise ValueError("A HackerOne username and personal API token are required.")
        self.username = account_name
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self._opener = opener or urllib.request.build_opener(_NoRedirectHandler())
        self._sleep = sleeper
        credentials = f"{self.username}:{token}".encode()
        self._authorization = "Basic " + base64.b64encode(credentials).decode("ascii")

    def test_connection(self):
        response = self._get("/hackers/me")
        resource = response.get("data")
        if not isinstance(resource, dict):
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned an invalid account response."
            )
        attributes = resource.get("attributes")
        if not isinstance(attributes, dict):
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned invalid account attributes."
            )
        return attributes

    def list_programs(self):
        return self._collection("/hackers/programs")

    def get_program(self, handle):
        return self._get("/programs/{}".format(urllib.parse.quote(str(handle), safe="")))

    def get_program_collection(self, handle, collection):
        if collection not in ("structured_scopes", "scope_exclusions", "policy_versions"):
            raise ValueError("Unsupported HackerOne collection.")
        path = "/programs/{}/{}".format(
            urllib.parse.quote(str(handle), safe=""),
            collection,
        )
        return self._collection(
            path,
            cursor_after_limit=(collection == "structured_scopes"),
        )

    def _collection(self, path, *, cursor_after_limit=False):
        collected = []
        for page in range(1, MAX_PAGE_COUNT + 1):
            payload = self._get(
                path,
                {"page[number]": page, "page[size]": PAGE_SIZE},
            )
            records = payload.get("data")
            if not isinstance(records, list):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned an invalid collection."
                )
            collected.extend(records)
            if len(records) < PAGE_SIZE:
                return self._deduplicate_collection(collected)

        if not cursor_after_limit:
            raise HackerOneAPIError(
                "pagination_limit",
                "The HackerOne collection exceeded the supported pagination limit.",
            )

        numeric_ids = []
        for record in collected:
            try:
                numeric_ids.append(int(record["id"]))
            except (KeyError, TypeError, ValueError):
                raise HackerOneAPIError(
                    "pagination_limit",
                    "The HackerOne scope collection cannot be paginated safely.",
                ) from None
        if not numeric_ids:
            raise HackerOneAPIError(
                "pagination_limit",
                "The HackerOne scope collection cannot be paginated safely.",
            )

        last_id = max(numeric_ids)
        for _ in range(MAX_CURSOR_PAGE_COUNT):
            payload = self._get(
                path,
                {
                    "filter[id__gt]": last_id,
                    "page[number]": 1,
                    "page[size]": PAGE_SIZE,
                    "sort": "id",
                },
            )
            records = payload.get("data")
            if not isinstance(records, list):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned an invalid collection."
                )
            if not records:
                return self._deduplicate_collection(collected)
            collected.extend(records)
            try:
                next_ids = [int(record["id"]) for record in records]
            except (KeyError, TypeError, ValueError):
                raise HackerOneAPIError(
                    "pagination_limit",
                    "The HackerOne scope collection cannot be paginated safely.",
                ) from None
            next_id = max(next_ids)
            if next_id <= last_id:
                raise HackerOneAPIError(
                    "pagination_limit",
                    "HackerOne returned a non-advancing scope cursor.",
                )
            last_id = next_id
            if len(records) < PAGE_SIZE:
                return self._deduplicate_collection(collected)
        raise HackerOneAPIError(
            "pagination_limit",
            "The HackerOne scope collection exceeded the supported cursor limit.",
        )

    @staticmethod
    def _deduplicate_collection(records):
        unique = {}
        for record in records:
            if not isinstance(record, dict) or not record.get("id"):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned a record without an ID."
                )
            unique.setdefault(str(record["id"]), record)
        return list(unique.values())

    def _get(self, path, params=None):
        if not path.startswith("/") or path.startswith("//") or ".." in path.split("/"):
            raise ValueError("Invalid HackerOne API path.")
        query = urllib.parse.urlencode(params or {})
        url = API_ROOT + path
        if query:
            url += "?" + query
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": self._authorization,
                "User-Agent": "Nubl-Integration-Hub/1.0",
            },
            method="GET",
        )
        for attempt in range(self.max_retries + 1):
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    body = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise HackerOneAPIError(
                            "response_too_large",
                            "HackerOne returned a response larger than the allowed limit.",
                        )
                    try:
                        payload = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        raise HackerOneAPIError(
                            "invalid_response",
                            "HackerOne returned an invalid JSON response.",
                        ) from None
                    if not isinstance(payload, dict):
                        raise HackerOneAPIError(
                            "invalid_response",
                            "HackerOne returned an invalid JSON response.",
                        )
                    return payload
            except urllib.error.HTTPError as error:
                status = error.code
                if (
                    status in (429, 500, 502, 503, 504)
                    and attempt < self.max_retries
                    and self._wait_before_retry(attempt, error.headers)
                ):
                    continue
                if status == 401:
                    code, message = (
                        "authentication_failed",
                        "HackerOne rejected the username or API token.",
                    )
                elif status == 403:
                    code, message = (
                        "permission_denied",
                        "The HackerOne account does not have permission to read this resource.",
                    )
                elif status == 404:
                    code, message = (
                        "resource_unavailable",
                        "The HackerOne resource is unavailable to this account.",
                    )
                elif status == 429:
                    code, message = "rate_limited", "HackerOne rate limit reached."
                elif 300 <= status < 400:
                    code, message = (
                        "redirect_blocked",
                        "HackerOne returned a redirect; it was blocked for credential safety.",
                    )
                else:
                    code, message = "http_error", "HackerOne returned an HTTP error."
                raise HackerOneAPIError(code, message, status=status) from None
            except TimeoutError:
                if attempt < self.max_retries:
                    self._sleep(min(2 ** attempt, MAX_RETRY_DELAY))
                    continue
                raise HackerOneAPIError(
                    "timeout", "The connection to HackerOne timed out."
                ) from None
            except urllib.error.URLError as error:
                if isinstance(error.reason, TimeoutError):
                    if attempt < self.max_retries:
                        self._sleep(min(2 ** attempt, MAX_RETRY_DELAY))
                        continue
                    raise HackerOneAPIError(
                        "timeout", "The connection to HackerOne timed out."
                    ) from None
                if attempt < self.max_retries:
                    self._sleep(min(2 ** attempt, MAX_RETRY_DELAY))
                    continue
                raise HackerOneAPIError(
                    "network_unavailable",
                    "HackerOne could not be reached. Check the internet connection.",
                ) from None
            except OSError:
                if attempt < self.max_retries:
                    self._sleep(min(2 ** attempt, MAX_RETRY_DELAY))
                    continue
                raise HackerOneAPIError(
                    "network_unavailable",
                    "HackerOne could not be reached. Check the internet connection.",
                ) from None
        raise HackerOneAPIError(
            "network_unavailable",
            "HackerOne could not be reached. Check the internet connection.",
        )

    def _wait_before_retry(self, attempt, headers):
        retry_after = headers.get("Retry-After") if headers else None
        delay = None
        if retry_after:
            try:
                delay = float(retry_after)
            except (TypeError, ValueError):
                try:
                    retry_at = datetime.strptime(
                        retry_after, "%a, %d %b %Y %H:%M:%S GMT"
                    ).replace(tzinfo=timezone.utc)  # noqa: UP017 - Python 3.10 support
                    delay = (retry_at - datetime.now(timezone.utc)).total_seconds()  # noqa: UP017
                except (TypeError, ValueError):
                    delay = None
        if delay is None:
            delay = 2 ** attempt
        if delay > MAX_RETRY_DELAY:
            return False
        self._sleep(max(0, delay))
        return True


class HackerOneConnector:
    integration_id = "hackerone"

    def __init__(self, client_factory=HackerOneAPIClient):
        self._client_factory = client_factory

    def definition(self):
        from core.integrations.models import IntegrationDefinition

        return IntegrationDefinition(
            integration_id=self.integration_id,
            name="HackerOne",
            category="Bug Bounty Platforms",
            description="استيراد برامج الباحث وسياساتها ونطاقاتها للقراءة فقط.",
            capabilities=("programs", "policies", "structured scopes", "scope exclusions"),
            permissions=("قراءة فقط",),
            logo_text="H1",
            authentication="HTTP Basic: اسم مستخدم HackerOne ورمز API الشخصي",
            limitations=("يعرض فقط البرامج والحقول المتاحة لحساب الباحث.",),
        )

    def test_connection(self, username, api_token):
        return self._client_factory(username, api_token).test_connection()

    def available_programs(self, username, api_token):
        client = self._client_factory(username, api_token)
        return [
            self._program_summary(record)
            for record in client.list_programs()
        ]

    def sync_programs(
        self,
        username,
        api_token,
        *,
        previous_programs=None,
        selected_program_id=None,
    ):
        client = self._client_factory(username, api_token)
        listed = client.list_programs()
        previous_programs = previous_programs or {}
        if selected_program_id is not None:
            selected_program_id = str(selected_program_id)
            listed = [
                record
                for record in listed
                if isinstance(record, dict)
                and str(record.get("id")) == selected_program_id
            ]
            if not listed:
                raise HackerOneAPIError(
                    "resource_unavailable",
                    "The selected HackerOne program is no longer available.",
                )
        imported = []
        warnings = []
        seen_ids = set()

        for record in listed:
            if not isinstance(record, dict) or not record.get("id"):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned a program without an ID."
                )
            attributes = self._attributes(record)
            handle = attributes.get("handle")
            name = attributes.get("name")
            if not isinstance(handle, str) or not handle.strip():
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned a program without a handle."
                )
            if not isinstance(name, str) or not name.strip():
                name = handle
            external_id = str(record["id"])
            seen_ids.add(external_id)
            previous = previous_programs.get(external_id) or {}
            imported.append(
                self._import_program(client, record, previous, warnings)
            )

        return imported, warnings, seen_ids

    @staticmethod
    def _program_summary(record):
        if not isinstance(record, dict) or not record.get("id"):
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned a program without an ID."
            )
        attributes = HackerOneConnector._attributes(record)
        handle = attributes.get("handle")
        if not isinstance(handle, str) or not handle.strip():
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned a program without a handle."
            )
        handle = handle.strip()
        name = attributes.get("name")
        return {
            "external_program_id": str(record["id"]),
            "handle": handle,
            "name": name.strip() if isinstance(name, str) and name.strip() else handle,
            "program_url": "https://hackerone.com/programs/{}".format(
                urllib.parse.quote(handle, safe="")
            ),
        }

    def _import_program(self, client, list_record, previous, warnings):
        attrs = self._attributes(list_record)
        handle = attrs["handle"].strip()
        external_id = str(list_record["id"])
        name = attrs.get("name")
        if not isinstance(name, str) or not name.strip():
            name = handle
        policy = attrs.get("policy") or ""
        rewards = {
            key: attrs[key]
            for key in ("offers_bounties", "currency", "minimum_bounty", "maximum_bounty")
            if key in attrs
        }
        provenance = {
            "program": {
                "endpoint": "GET /v1/hackers/programs",
                "source_record_id": external_id,
            },
            "source": "HackerOne Hacker API",
            "read_only": True,
        }
        access_status = "available"
        scope_status = "unknown"
        structured_scopes = None
        exclusions = None
        policy_versions = None
        scope_exclusions = previous.get(
            "scope_exclusions", previous.get("restrictions", [])
        )
        scope_coverage = {
            "in_scope": "unknown",
            "out_of_scope": "unknown",
            "scope_exclusions": "unknown",
            "unsupported_assets": "not_exposed",
        }

        try:
            detail_payload = client.get_program(handle)
            detail_record = detail_payload.get("data")
            if not isinstance(detail_record, dict):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned invalid program details."
                )
            detail_attrs = self._attributes(detail_record)
            detail_name = detail_attrs.get("name")
            if isinstance(detail_name, str) and detail_name.strip():
                name = detail_name
            policy = detail_attrs.get("policy") or policy
            for key in ("offers_bounties", "currency", "minimum_bounty", "maximum_bounty"):
                if key in detail_attrs:
                    rewards[key] = detail_attrs[key]
            provenance["program_details"] = {
                "endpoint": "GET /v1/programs/{handle}",
                "source_record_id": str(detail_record.get("id") or external_id),
            }
            open_scope = detail_attrs.get("open_scope")
            for collection_name in (
                "structured_scopes",
                "scope_exclusions",
                "policy_versions",
            ):
                try:
                    values = client.get_program_collection(handle, collection_name)
                except HackerOneAPIError as error:
                    if error.code not in (
                        "authentication_failed",
                        "permission_denied",
                        "resource_unavailable",
                    ):
                        raise
                    warnings.append(
                        {
                            "code": "researcher_scope_unavailable"
                            if error.code == "authentication_failed"
                            else error.code,
                            "message": f"{collection_name} is unavailable for program {handle}.",
                        }
                    )
                    values = None
                if collection_name == "structured_scopes":
                    structured_scopes = values
                elif collection_name == "scope_exclusions":
                    exclusions = values
                else:
                    policy_versions = values
            if policy_versions:
                policy_record = self._latest_record(policy_versions)
                policy_attrs = self._attributes(policy_record)
                policy = policy_attrs.get("policy") or policy
                provenance["policy"] = {
                    "endpoint": "GET /v1/programs/{handle}/policy_versions",
                    "source_record_ids": [
                        str(item.get("id")) for item in policy_versions if item.get("id")
                    ],
                }
            if structured_scopes is None:
                scope_status = "unavailable"
                in_scope = previous.get("in_scope_assets", [])
                out_scope = previous.get("out_of_scope_assets", [])
                unclassified = previous.get(
                    "unknown_scope_assets", previous.get("unclassified_assets", [])
                )
                scope_type = previous.get("scope_type", "unknown")
                scope_coverage = previous.get("scope_coverage") or {
                    "in_scope": "unavailable",
                    "out_of_scope": "unavailable",
                    "scope_exclusions": "unavailable",
                    "unsupported_assets": "not_exposed",
                }
            else:
                scope_status = "available"
                in_scope, out_scope, unclassified = self._normalize_scopes(
                    structured_scopes
                )
                scope_coverage = {
                    "in_scope": "available",
                    "out_of_scope": "available",
                    "scope_exclusions": (
                        "available" if exclusions is not None else "unavailable"
                    ),
                    "unsupported_assets": "not_exposed",
                }
                if open_scope is True:
                    scope_type = "open"
                elif structured_scopes:
                    scope_type = "structured"
                elif open_scope is False:
                    scope_type = "limited"
                else:
                    scope_type = "unknown"
                provenance["structured_scopes"] = {
                    "endpoint": "GET /v1/programs/{handle}/structured_scopes",
                    "source_record_ids": [
                        str(item.get("id")) for item in structured_scopes if item.get("id")
                    ],
                }
            if exclusions is None:
                scope_exclusions = previous.get(
                    "scope_exclusions", previous.get("restrictions", [])
                )
            else:
                scope_exclusions = self._normalize_exclusions(exclusions)
                provenance["scope_exclusions"] = {
                    "endpoint": "GET /v1/programs/{handle}/scope_exclusions",
                    "source_record_ids": [
                        str(item.get("id")) for item in exclusions if item.get("id")
                    ],
                }
            restrictions = []
        except HackerOneAPIError as error:
            if error.code == "authentication_failed" and error.status == 401:
                scope_status = "unavailable"
                in_scope = []
                out_scope = []
                unclassified = []
                scope_exclusions = []
                restrictions = []
                scope_type = "unknown"
                scope_coverage = {
                    "in_scope": "unavailable",
                    "out_of_scope": "unavailable",
                    "scope_exclusions": "unavailable",
                    "unsupported_assets": "not_exposed",
                }
                provenance["program_details"] = {
                    "endpoint": "GET /v1/programs/{handle}",
                    "status": "unavailable",
                    "http_status": error.status,
                }
                warnings.append(
                    {
                        "code": "researcher_scope_unavailable",
                        "message": (
                            "Program details and verified scope are not available "
                            f"through the researcher API for {handle}."
                        ),
                    }
                )
            elif error.code not in ("permission_denied", "resource_unavailable"):
                raise
            else:
                access_status = "unavailable"
                scope_status = "unavailable"
                warnings.append(
                    {
                        "code": error.code,
                        "message": f"Program details are unavailable for {handle}.",
                    }
                )
                in_scope = previous.get("in_scope_assets", [])
                out_scope = previous.get("out_of_scope_assets", [])
                unclassified = previous.get(
                    "unknown_scope_assets", previous.get("unclassified_assets", [])
                )
                scope_exclusions = previous.get(
                    "scope_exclusions", previous.get("restrictions", [])
                )
                restrictions = []
                scope_type = previous.get("scope_type", "unknown")
                scope_coverage = {
                    "in_scope": "unavailable",
                    "out_of_scope": "unavailable",
                    "scope_exclusions": "unavailable",
                    "unsupported_assets": "not_exposed",
                }

        return ImportedProgram(
            integration_id=self.integration_id,
            external_program_id=external_id,
            source_record_id=external_id,
            handle=handle,
            name=name,
            program_url="https://hackerone.com/{}".format(
                urllib.parse.quote(handle, safe="")
            ),
            policy=policy,
            in_scope_assets=in_scope,
            out_of_scope_assets=out_scope,
            scope_exclusions=scope_exclusions,
            unsupported_assets=[],
            unknown_scope_assets=unclassified,
            unclassified_assets=unclassified,
            scope_coverage=scope_coverage,
            scope_type=scope_type,
            restrictions=restrictions,
            rewards=rewards,
            last_synced_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017 - Python 3.10 support
            data_provenance=provenance,
            access_status=access_status,
            scope_status=scope_status,
        )

    @staticmethod
    def _latest_record(records):
        if not records or any(not isinstance(item, dict) for item in records):
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned invalid policy versions."
            )
        return max(
            records,
            key=lambda item: (
                HackerOneConnector._attributes(item).get("created_at", ""),
                str(item.get("id", "")),
            ),
        )

    @staticmethod
    def _attributes(record):
        if not isinstance(record, dict):
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned an invalid resource."
            )
        attributes = record.get("attributes")
        if attributes is None:
            return {}
        if not isinstance(attributes, dict):
            raise HackerOneAPIError(
                "invalid_response", "HackerOne returned invalid resource attributes."
            )
        return attributes

    @staticmethod
    def _normalize_scopes(records):
        in_scope, out_scope, unclassified = [], [], []
        for record in records:
            if not isinstance(record, dict):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned an invalid scope record."
                )
            attrs = HackerOneConnector._attributes(record)
            identifier = attrs.get("asset_identifier")
            if not isinstance(identifier, str) or not identifier.strip():
                raise HackerOneAPIError(
                    "invalid_response",
                    "HackerOne returned a scope record without an asset identifier.",
                )
            normalized = {
                "asset_identifier": identifier.strip(),
                "asset_type": attrs.get("asset_type") or "unknown",
                "eligible_for_submission": attrs.get("eligible_for_submission"),
                "eligible_for_bounty": attrs.get("eligible_for_bounty"),
                "instruction": attrs.get("instruction") or "",
                "source_record_id": str(record.get("id") or ""),
            }
            eligibility = attrs.get("eligible_for_submission")
            if eligibility is True:
                in_scope.append(normalized)
            elif eligibility is False:
                out_scope.append(normalized)
            else:
                unclassified.append(normalized)
        return in_scope, out_scope, unclassified

    @staticmethod
    def _normalize_exclusions(records):
        normalized = []
        for record in records:
            if not isinstance(record, dict):
                raise HackerOneAPIError(
                    "invalid_response", "HackerOne returned an invalid exclusion record."
                )
            attrs = HackerOneConnector._attributes(record)
            normalized.append(
                {
                    "category": attrs.get("category") or "",
                    "description": attrs.get("description") or "",
                    "source_record_id": str(record.get("id") or ""),
                }
            )
        return normalized
