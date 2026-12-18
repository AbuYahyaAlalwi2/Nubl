import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

from core.integrations.errors import IntegrationAPIError
from core.integrations.service import IntegrationService
from core.integrations.yeswehack import (
    API_ROOT,
    YesWeHackAPIClient,
    YesWeHackConnector,
)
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


def _program_list(items, page=1, pages=1):
    return {
        "items": items,
        "page": page,
        "nb_pages": pages,
        "results_per_page": 100,
        "nb_results": len(items),
    }


class YesWeHackClientTests(unittest.TestCase):
    def test_pat_header_is_sent_only_on_get_requests(self):
        opener = _QueueOpener([_Response(_program_list([]))])
        client = YesWeHackAPIClient("pat-secret-value", opener=opener, max_retries=0)

        client.test_connection()

        request, timeout = opener.requests[0]
        self.assertTrue(request.full_url.startswith(API_ROOT))
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.get_header("X-auth-token"), "pat-secret-value")
        self.assertIn("filter%5Bvisibility%5D=all", request.full_url)
        self.assertGreater(timeout, 0)

    def test_program_list_paginates_with_api_page_count(self):
        first = [
            {"pid": str(index), "slug": f"program-{index}"} for index in range(100)
        ]
        second = [{"pid": "100", "slug": "program-100"}]
        opener = _QueueOpener(
            [
                _Response(_program_list(first, page=1, pages=2)),
                _Response(_program_list(second, page=2, pages=2)),
            ]
        )
        client = YesWeHackAPIClient("pat", opener=opener, max_retries=0)

        records = client.list_programs()

        self.assertEqual(len(records), 101)
        self.assertIn("page=2", opener.requests[1][0].full_url)
        self.assertTrue(all(request.method == "GET" for request, _ in opener.requests))

    def test_auth_permission_resource_and_rate_limit_errors_are_distinct(self):
        expected = {
            401: "authentication_failed",
            403: "permission_denied",
            404: "resource_unavailable",
            429: "rate_limited",
        }
        for status, code in expected.items():
            failure = urllib.error.HTTPError(
                API_ROOT + "/programs",
                status,
                "request failed",
                {},
                io.BytesIO(b""),
            )
            client = YesWeHackAPIClient(
                "sentinel-secret",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(status=status):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn("sentinel-secret", str(raised.exception))

    def test_429_retries_with_bounded_retry_after(self):
        limited = urllib.error.HTTPError(
            API_ROOT + "/programs",
            429,
            "rate limited",
            {"Retry-After": "2"},
            io.BytesIO(b""),
        )
        delays = []
        opener = _QueueOpener([limited, _Response(_program_list([]))])
        client = YesWeHackAPIClient(
            "pat",
            opener=opener,
            max_retries=1,
            sleeper=delays.append,
        )

        client.test_connection()

        self.assertEqual(delays, [2.0])
        self.assertEqual(len(opener.requests), 2)

    def test_timeout_and_offline_errors_are_sanitized(self):
        for failure, code in (
            (TimeoutError(), "timeout"),
            (urllib.error.URLError("offline"), "network_unavailable"),
        ):
            client = YesWeHackAPIClient(
                "sentinel-secret",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(code=code):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn("sentinel-secret", str(raised.exception))

    def test_missing_pagination_metadata_is_rejected(self):
        client = YesWeHackAPIClient(
            "pat",
            opener=_QueueOpener([_Response({"items": []})]),
            max_retries=0,
        )
        with self.assertRaises(IntegrationAPIError) as raised:
            client.list_programs()
        self.assertEqual(raised.exception.code, "invalid_response")


def _listed_program(pid="pid-1", slug="sample-program"):
    return {
        "pid": pid,
        "slug": slug,
        "title": "Sample Program",
        "type": "bug_bounty",
        "status": "active",
        "bounty_reward_min": 100,
        "bounty_reward_max": 500,
    }


def _program_detail(pid="pid-1", slug="sample-program"):
    return {
        **_listed_program(pid, slug),
        "id": 123,
        "rules": "Published testing policy",
        "scopes": [
            {
                "scope": "web",
                "scope_type": "url",
                "scope_type_name": "Website",
                "asset_value": "https://app.example.test",
                "report_count": 0,
            }
        ],
        "out_of_scope": ["https://admin.example.test"],
        "qualifying_vulnerability": ["XSS"],
        "non_qualifying_vulnerability": ["Self-XSS"],
        "reward_grid_default": {"high": 250},
    }


class _FakeClient:
    def __init__(self, *, scope_error=None, detail_error=None):
        self.scope_error = scope_error
        self.detail_error = detail_error
        self.requests = []
        self.scope_asset = "https://app.example.test"

    def test_connection(self):
        self.requests.append("GET /programs")
        return True

    def list_programs(self):
        self.requests.append("GET /programs")
        return [_listed_program()]

    def get_program(self, slug):
        self.requests.append(f"GET /programs/{slug}")
        if self.detail_error:
            raise self.detail_error
        detail = _program_detail()
        detail["scopes"][0]["asset_value"] = self.scope_asset
        return detail

    def get_program_scopes(self, slug):
        self.requests.append(f"GET /programs/{slug}/scopes")
        if self.scope_error:
            raise self.scope_error
        return {
            "items": [
                {
                    "scope": "web",
                    "scope_type": "url",
                    "scope_type_name": "Website",
                    "asset_value": self.scope_asset,
                    "report_count": 0,
                },
                {
                    "scope": "unknown",
                    "scope_type": "unknown",
                    "scope_type_name": "Unclassified",
                    "asset_value": "https://unknown.example.test",
                    "report_count": 0,
                },
            ]
        }


class YesWeHackConnectorTests(unittest.TestCase):
    def test_scope_and_out_of_scope_stay_separate_and_reads_only(self):
        client = _FakeClient()
        connector = YesWeHackConnector(client_factory=lambda *_args: client)

        available = connector.available_programs("personal-access-token", "pat")
        self.assertEqual(available[0]["external_program_id"], "pid-1")

        imported, warnings, seen = connector.sync_programs(
            "personal-access-token", "pat", selected_program_id="pid-1"
        )

        program = imported[0]
        self.assertEqual(warnings, [])
        self.assertEqual(seen, {"pid-1"})
        self.assertEqual(
            [item["asset_identifier"] for item in program.in_scope_assets],
            ["https://app.example.test"],
        )
        self.assertEqual(
            [item["asset_identifier"] for item in program.out_of_scope_assets],
            ["https://admin.example.test"],
        )
        self.assertEqual(
            [item["asset_identifier"] for item in program.unknown_scope_assets],
            ["https://unknown.example.test"],
        )
        self.assertEqual(program.scope_exclusions, [])
        self.assertEqual(program.scope_coverage["scope_exclusions"], "not_exposed")
        self.assertIn("Self-XSS", json.dumps(program.restrictions))
        self.assertEqual(program.policy, "Published testing policy")
        self.assertTrue(all(request.startswith("GET ") for request in client.requests))

    def test_unavailable_scopes_preserve_previous_snapshot_and_fail_closed(self):
        client = _FakeClient(
            scope_error=IntegrationAPIError("permission_denied", "Denied.")
        )
        connector = YesWeHackConnector(client_factory=lambda *_args: client)
        previous = [{"asset_identifier": "old.example.test", "source_record_id": "old"}]

        imported, warnings, _seen = connector.sync_programs(
            "personal-access-token",
            "pat",
            previous_programs={
                "pid-1": {
                    "in_scope_assets": previous,
                    "out_of_scope_assets": [],
                    "scope_type": "structured",
                }
            },
        )

        self.assertEqual(imported[0].scope_status, "unavailable")
        self.assertEqual(imported[0].in_scope_assets, previous)
        self.assertEqual(warnings[0]["code"], "permission_denied")

    def test_inaccessible_program_details_are_not_treated_as_empty_scope(self):
        client = _FakeClient(
            detail_error=IntegrationAPIError("resource_unavailable", "Unavailable.")
        )
        connector = YesWeHackConnector(client_factory=lambda *_args: client)
        previous = [{"asset_identifier": "old.example.test"}]

        imported, warnings, _seen = connector.sync_programs(
            "personal-access-token",
            "pat",
            previous_programs={
                "pid-1": {
                    "in_scope_assets": previous,
                    "scope_type": "structured",
                }
            },
        )

        self.assertEqual(imported[0].access_status, "unavailable")
        self.assertEqual(imported[0].in_scope_assets, previous)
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


class YesWeHackServiceTests(unittest.TestCase):
    def test_pat_is_namespaced_out_of_sqlite_logs_and_removed_on_disconnect(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        database = Database(Path(temporary_directory.name) / "nubl.sqlite3")
        credentials = _MemoryCredentials()
        client = _FakeClient()
        connector = YesWeHackConnector(client_factory=lambda *_args: client)
        service = IntegrationService(
            database, credential_store=credentials, connector=connector
        )
        secret = "sentinel-ywh-pat"

        service.connect("personal-access-token", secret)
        service.test_connection()
        service.sync_programs()

        with database.connect() as connection:
            tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            values = []
            for table in tables:
                for row in connection.execute(
                    'SELECT * FROM "{}"'.format(table["name"].replace('"', '""'))
                ):
                    values.extend(str(value) for value in row if value is not None)
        self.assertNotIn(secret, "\n".join(values))
        self.assertEqual(
            credentials.values[("yeswehack", "personal-access-token")], secret
        )

        client.scope_asset = "https://new.example.test"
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

        service.disconnect()

        self.assertEqual(credentials.values, {})
        self.assertEqual(service.status()["status"], "disconnected")


if __name__ == "__main__":
    unittest.main()
