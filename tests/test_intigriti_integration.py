import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

from core.integrations.errors import IntegrationAPIError
from core.integrations.intigriti import (
    API_ROOT,
    IntigritiAPIClient,
    IntigritiConnector,
)
from core.integrations.service import IntegrationService
from storage import Database


class _Response:
    def __init__(self, value, headers=None):
        self._body = json.dumps(value).encode("utf-8")
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit=-1):
        return self._body


class _QueueOpener:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _page(records, total):
    return {"maxCount": total, "records": records}


class IntigritiClientTests(unittest.TestCase):
    def test_bearer_auth_and_get_only(self):
        opener = _QueueOpener([_Response(_page([], 0))])
        client = IntigritiAPIClient("pat-secret", opener=opener, max_retries=0)

        self.assertTrue(client.test_connection())

        request, timeout = opener.requests[0]
        self.assertEqual(request.method, "GET")
        self.assertEqual(
            request.full_url,
            API_ROOT + "/external/researcher/v1/programs?limit=1&offset=0",
        )
        self.assertEqual(request.get_header("Authorization"), "Bearer pat-secret")
        self.assertGreater(timeout, 0)

    def test_program_pagination_uses_limit_and_offset(self):
        first = [
            {"id": str(index), "handle": f"program-{index}"} for index in range(500)
        ]
        second = [{"id": "500", "handle": "program-500"}]
        opener = _QueueOpener(
            [_Response(_page(first, 501)), _Response(_page(second, 501))]
        )
        client = IntigritiAPIClient("pat", opener=opener, max_retries=0)

        records = client.list_programs()

        self.assertEqual(len(records), 501)
        self.assertIn("limit=500&offset=0", opener.requests[0][0].full_url)
        self.assertIn("limit=500&offset=500", opener.requests[1][0].full_url)
        self.assertTrue(all(request.method == "GET" for request, _ in opener.requests))

    def test_invalid_pagination_is_rejected(self):
        for payload in (
            {"records": []},
            {"records": [], "maxCount": True},
            {"records": [None], "maxCount": 1},
        ):
            client = IntigritiAPIClient(
                "pat",
                opener=_QueueOpener([_Response(payload)]),
                max_retries=0,
            )
            with self.subTest(payload=payload):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.list_programs()
                self.assertEqual(raised.exception.code, "invalid_response")

    def test_connection_does_not_accept_an_invalid_program_list_shape(self):
        client = IntigritiAPIClient(
            "pat",
            opener=_QueueOpener([_Response({"not": "a page"})]),
            max_retries=0,
        )
        with self.assertRaises(IntegrationAPIError) as raised:
            client.test_connection()
        self.assertEqual(raised.exception.code, "invalid_response")

    def test_401_403_404_and_429_are_sanitized_without_secret(self):
        expected = {
            401: "authentication_failed",
            403: "permission_or_rate_limit",
            404: "resource_unavailable",
            429: "rate_limited",
        }
        for status, code in expected.items():
            failure = urllib.error.HTTPError(
                API_ROOT + "/external/researcher/v1/programs",
                status,
                "request failed",
                {},
                io.BytesIO(b""),
            )
            client = IntigritiAPIClient(
                "sentinel-secret",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(status=status):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, code)
                self.assertEqual(raised.exception.status, status)
                self.assertNotIn("sentinel-secret", str(raised.exception))

    def test_403_is_not_retried_as_a_rate_limit(self):
        failure = urllib.error.HTTPError(
            API_ROOT + "/external/researcher/v1/programs",
            403,
            "forbidden",
            {},
            io.BytesIO(b""),
        )
        opener = _QueueOpener([failure])
        client = IntigritiAPIClient("pat", opener=opener, max_retries=2)

        with self.assertRaises(IntegrationAPIError):
            client.test_connection()

        self.assertEqual(len(opener.requests), 1)

    def test_timeout_and_offline_errors_are_sanitized(self):
        for failure, code in (
            (TimeoutError(), "timeout"),
            (urllib.error.URLError("offline"), "network_unavailable"),
        ):
            client = IntigritiAPIClient(
                "sentinel-secret",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(code=code):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn("sentinel-secret", str(raised.exception))


def _overview(program_id="program-guid-1"):
    return {
        "id": program_id,
        "handle": "sample-program",
        "name": "Sample Program",
        "minBounty": {"value": 50, "currency": "EUR"},
        "maxBounty": {"value": 500, "currency": "EUR"},
    }


def _detail(program_id="program-guid-1"):
    return {
        **_overview(program_id),
        "domains": {
            "id": "domains-version-1",
            "createdAt": 1710000000,
            "content": [
                {
                    "id": "domain-1",
                    "type": {"id": 1, "value": "URL"},
                    "endpoint": "https://app.example.test",
                    "tier": {"id": 2, "value": "Tier 3"},
                    "description": "Primary application",
                },
                {
                    "id": "domain-2",
                    "type": {"id": 7, "value": "Wildcard"},
                    "endpoint": "*.example.test",
                    "tier": {"id": 5, "value": "Out of scope"},
                    "description": "Excluded wildcard",
                },
                {
                    "id": "domain-3",
                    "type": {"id": 6, "value": "Other"},
                    "endpoint": "special asset",
                    "tier": {"id": 99, "value": "Unrecognized"},
                    "description": "Unknown tier",
                },
            ],
        },
        "rulesOfEngagement": {
            "id": "rules-version-1",
            "createdAt": 1710000001,
            "content": {
                "description": "Follow published rules.",
                "safeHarbour": True,
                "testingRequirements": {
                    "automatedTooling": 1,
                    "userAgent": "Researcher Nubl",
                    "requestHeader": None,
                    "intigritiMe": False,
                },
            },
        },
        "webLinks": {
            "detail": "https://app.intigriti.com/researcher/programs/company/sample"
        },
        "status": {"id": 3, "value": "Open"},
        "type": {"id": 1, "value": "Bug bounty"},
        "confidentialityLevel": {"id": 4, "value": "Public"},
        "following": True,
    }


class _FakeClient:
    def __init__(self, *, detail_error=None, no_domains=False):
        self.detail_error = detail_error
        self.no_domains = no_domains
        self.requests = []
        self.domain_endpoint = "https://app.example.test"

    def test_connection(self):
        self.requests.append("GET /v1/programs")
        return True

    def list_programs(self):
        self.requests.append("GET /v1/programs")
        return [_overview()]

    def list_activities(self):
        self.requests.append("GET /v1/programs/activities")
        return [
            {
                "programId": "program-guid-1",
                "activity": {
                    "fromVersionId": "domains-version-1",
                    "toVersionId": "domains-version-2",
                },
                "type": {"id": 1, "value": "New domains version added"},
                "createdAt": 1710000002,
                "following": True,
            }
        ]

    def get_program(self, program_id):
        self.requests.append(f"GET /v1/programs/{program_id}")
        if self.detail_error:
            raise self.detail_error
        value = _detail(program_id)
        if self.no_domains:
            value.pop("domains")
        else:
            value["domains"]["content"][0]["endpoint"] = self.domain_endpoint
        return value


class IntigritiConnectorTests(unittest.TestCase):
    def test_normalizes_scope_tiers_policy_rewards_and_activity(self):
        client = _FakeClient()
        connector = IntigritiConnector(client_factory=lambda *_args: client)

        available = connector.available_programs("pat", "pat")
        self.assertEqual(
            available[0]["external_program_id"], "program-guid-1"
        )

        imported, warnings, seen = connector.sync_programs(
            "pat", "pat", selected_program_id="program-guid-1"
        )

        program = imported[0]
        self.assertEqual(warnings, [])
        self.assertEqual(seen, {"program-guid-1"})
        self.assertEqual(
            [item["asset_identifier"] for item in program.in_scope_assets],
            ["https://app.example.test"],
        )
        self.assertEqual(
            [item["asset_identifier"] for item in program.out_of_scope_assets],
            ["*.example.test"],
        )
        self.assertEqual(
            [item["asset_identifier"] for item in program.unknown_scope_assets],
            ["special asset"],
        )
        self.assertEqual(program.scope_coverage["in_scope"], "partial")
        self.assertEqual(program.scope_exclusions, [])
        self.assertEqual(program.policy, "Follow published rules.")
        self.assertEqual(program.rewards["maxBounty"]["value"], 500)
        self.assertEqual(
            program.data_provenance["domains"]["source_record_id"],
            "domains-version-1",
        )
        self.assertEqual(len(program.data_provenance["activities"]["records"]), 1)
        self.assertTrue(all(request.startswith("GET ") for request in client.requests))

    def test_missing_domain_data_preserves_old_scope_and_marks_unavailable(self):
        client = _FakeClient(no_domains=True)
        connector = IntigritiConnector(client_factory=lambda *_args: client)
        old_scope = [{"asset_identifier": "old.example.test"}]

        imported, warnings, _seen = connector.sync_programs(
            "pat",
            "pat",
            previous_programs={
                "program-guid-1": {
                    "in_scope_assets": old_scope,
                    "out_of_scope_assets": [],
                    "scope_type": "structured",
                }
            },
        )

        self.assertEqual(imported[0].scope_status, "unavailable")
        self.assertEqual(imported[0].in_scope_assets, old_scope)
        self.assertEqual(imported[0].scope_coverage["in_scope"], "unavailable")
        self.assertEqual(warnings[0]["code"], "scope_unavailable")

    def test_terms_or_rate_limit_403_preserves_cached_scope_and_fails_closed(self):
        client = _FakeClient(
            detail_error=IntegrationAPIError(
                "permission_or_rate_limit", "Access or rate limit.", status=403
            )
        )
        connector = IntigritiConnector(client_factory=lambda *_args: client)
        old_scope = [{"asset_identifier": "old.example.test"}]

        imported, warnings, _seen = connector.sync_programs(
            "pat",
            "pat",
            previous_programs={
                "program-guid-1": {
                    "in_scope_assets": old_scope,
                    "scope_type": "structured",
                }
            },
        )

        self.assertEqual(imported[0].access_status, "unavailable")
        self.assertEqual(imported[0].in_scope_assets, old_scope)
        self.assertEqual(warnings[0]["code"], "permission_or_rate_limit")

    def test_activity_403_stops_sync_before_detail_requests(self):
        class RateLimitedActivityClient(_FakeClient):
            def list_activities(self):
                self.requests.append("GET /v1/programs/activities")
                raise IntegrationAPIError(
                    "permission_or_rate_limit", "Access or rate limit.", status=403
                )

        client = RateLimitedActivityClient()
        connector = IntigritiConnector(client_factory=lambda *_args: client)

        with self.assertRaises(IntegrationAPIError) as raised:
            connector.sync_programs("pat", "pat")

        self.assertEqual(raised.exception.code, "permission_or_rate_limit")
        self.assertFalse(
            any(
                request.startswith("GET /v1/programs/")
                and request != "GET /v1/programs/activities"
                for request in client.requests
            )
        )

    def test_cached_program_missing_from_list_is_rechecked_and_blocked_if_unavailable(
        self,
    ):
        class MissingProgramClient(_FakeClient):
            def list_programs(self):
                return []

            def get_program(self, _program_id):
                raise IntegrationAPIError(
                    "resource_unavailable", "Unavailable.", status=404
                )

        connector = IntigritiConnector(
            client_factory=lambda *_args: MissingProgramClient()
        )
        old_scope = [{"asset_identifier": "old.example.test"}]

        imported, warnings, seen = connector.sync_programs(
            "pat",
            "pat",
            previous_programs={
                "program-guid-1": {
                    "handle": "sample-program",
                    "name": "Sample Program",
                    "in_scope_assets": old_scope,
                    "scope_type": "structured",
                }
            },
        )

        self.assertEqual(seen, {"program-guid-1"})
        self.assertEqual(imported[0].access_status, "unavailable")
        self.assertEqual(imported[0].in_scope_assets, old_scope)
        self.assertEqual(warnings[0]["code"], "resource_unavailable")


class _MemoryCredentials:
    def __init__(self):
        self.values = {}

    def save(self, account, secret, *, integration_id="hackerone"):
        self.values[(integration_id, account)] = secret

    def read(self, account, *, integration_id="hackerone"):
        return self.values.get((integration_id, account))

    def delete(self, account, *, integration_id="hackerone"):
        self.values.pop((integration_id, account), None)


class IntigritiServiceTests(unittest.TestCase):
    def test_repeated_sync_does_not_duplicate_program_or_leak_pat(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        database = Database(Path(temporary_directory.name) / "nubl.sqlite3")
        credentials = _MemoryCredentials()
        client = _FakeClient()
        connector = IntigritiConnector(client_factory=lambda *_args: client)
        service = IntegrationService(
            database, credential_store=credentials, connector=connector
        )
        secret = "sentinel-intigriti-pat"

        service.connect("researcher", secret)
        service.sync_programs()
        service.sync_programs()

        self.assertEqual(len(service.programs()), 1)
        with database.connect() as connection:
            version_count = connection.execute(
                "SELECT COUNT(*) AS count FROM integration_program_versions"
            ).fetchone()["count"]
            logs = connection.execute("SELECT details FROM audit_log").fetchall()
        self.assertEqual(version_count, 1)
        self.assertNotIn(secret, json.dumps([dict(row) for row in logs]))
        self.assertNotIn(secret, json.dumps(service.programs()))
        self.assertEqual(credentials.values[("intigriti", "researcher")], secret)

        service.disconnect()

        self.assertNotIn(("intigriti", "researcher"), credentials.values)
        self.assertEqual(service.status()["status"], "disconnected")

    def test_scope_change_creates_review_and_blocks_the_removed_asset(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        database = Database(Path(temporary_directory.name) / "nubl.sqlite3")
        client = _FakeClient()
        connector = IntigritiConnector(client_factory=lambda *_args: client)
        service = IntegrationService(
            database, credential_store=_MemoryCredentials(), connector=connector
        )

        service.connect("researcher", "pat")
        service.sync_programs()
        client.domain_endpoint = "https://new.example.test"
        service.sync_programs()

        self.assertTrue(
            any(review["status"] == "pending" for review in service.reviews())
        )
        self.assertTrue(
            any(
                block["asset_identifier"] == "https://app.example.test"
                for block in service.scope_blocks()
            )
        )


if __name__ == "__main__":
    unittest.main()
