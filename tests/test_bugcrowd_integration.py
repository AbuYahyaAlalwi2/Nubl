import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

from core.integrations.bugcrowd import (
    API_ROOTS,
    BugcrowdAPIClient,
    BugcrowdConnector,
)
from core.integrations.errors import IntegrationAPIError
from core.integrations.models import ImportedProgram, IntegrationDefinition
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


def _collection(records, *, has_more=False, offset=0, limit=100):
    return {
        "data": records,
        "pagination": {
            "offset": offset,
            "limit": limit,
            "total_count": len(records) + offset,
            "has_more": has_more,
        },
    }


def _engagement_record(identifier="e-1", code="sample", state="in_progress"):
    return {
        "id": identifier,
        "type": "engagement",
        "attributes": {"code": code, "name": "Sample Program", "state": state},
    }


class BugcrowdClientTests(unittest.TestCase):
    def test_region_token_and_get_only_are_explicit(self):
        for region, host in (
            ("us", "https://hacker-api.bugcrowd.com"),
            ("eu", "https://hacker-api.eu.bugcrowd.net"),
        ):
            opener = _QueueOpener([_Response(_collection([]))])
            client = BugcrowdAPIClient(
                region,
                "Token token-id:token-secret",
                opener=opener,
                max_retries=0,
            )

            client.test_connection()

            request, timeout = opener.requests[0]
            self.assertTrue(request.full_url.startswith(host))
            self.assertEqual(request.method, "GET")
            self.assertEqual(
                request.get_header("Authorization"),
                "Token token-id:token-secret",
            )
            self.assertGreater(timeout, 0)
        self.assertEqual(len(API_ROOTS), 2)

    def test_rejects_missing_token_prefix_and_invalid_region(self):
        with self.assertRaises(ValueError):
            BugcrowdAPIClient("us", "raw-token")
        with self.assertRaises(ValueError):
            BugcrowdAPIClient("apac", "Token id:secret")

    def test_pagination_uses_offset_and_stops_from_api_flag(self):
        first = [{"id": str(index)} for index in range(100)]
        second = [{"id": "100"}]
        opener = _QueueOpener(
            [
                _Response(_collection(first, has_more=True, limit=100)),
                _Response(_collection(second, offset=100, limit=100)),
            ]
        )
        client = BugcrowdAPIClient(
            "us", "Token id:secret", opener=opener, max_retries=0
        )

        records = client.list_engagements()

        self.assertEqual(len(records), 101)
        self.assertIn("offset=100", opener.requests[1][0].full_url)
        self.assertEqual([item[0].method for item in opener.requests], ["GET", "GET"])

    def test_auth_permission_not_found_and_rate_limit_errors_are_distinct(self):
        expected = {
            401: "authentication_failed",
            403: "permission_denied",
            404: "resource_unavailable",
            429: "rate_limited",
        }
        for status, code in expected.items():
            failure = urllib.error.HTTPError(
                "https://hacker-api.bugcrowd.com/v1/engagements",
                status,
                "request failed",
                {},
                io.BytesIO(b""),
            )
            client = BugcrowdAPIClient(
                "us",
                "Token id:sentinel-secret",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(status=status):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn("sentinel-secret", str(raised.exception))

    def test_timeout_and_network_failure_are_safe(self):
        for failure, code in (
            (TimeoutError(), "timeout"),
            (urllib.error.URLError("offline"), "network_unavailable"),
        ):
            client = BugcrowdAPIClient(
                "eu",
                "Token id:sentinel-secret",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(code=code):
                with self.assertRaises(IntegrationAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn("sentinel-secret", str(raised.exception))

    def test_rate_limit_retries_only_within_retry_after_cap(self):
        limited = urllib.error.HTTPError(
            "https://hacker-api.bugcrowd.com/v1/engagements",
            429,
            "rate limited",
            {"Retry-After": "4"},
            io.BytesIO(b""),
        )
        delays = []
        opener = _QueueOpener([limited, _Response(_collection([]))])
        client = BugcrowdAPIClient(
            "us",
            "Token id:secret",
            opener=opener,
            max_retries=1,
            sleeper=delays.append,
        )

        client.test_connection()

        self.assertEqual(delays, [4.0])
        self.assertEqual(len(opener.requests), 2)

    def test_invalid_pagination_shape_fails_closed(self):
        client = BugcrowdAPIClient(
            "us",
            "Token id:secret",
            opener=_QueueOpener([_Response({"data": []})]),
            max_retries=0,
        )
        with self.assertRaises(IntegrationAPIError) as raised:
            client.list_engagements()
        self.assertEqual(raised.exception.code, "invalid_response")


class BugcrowdConnectorTests(unittest.TestCase):
    class _Client:
        region = "us"

        def __init__(self, *, inaccessible_scope=False):
            self.inaccessible_scope = inaccessible_scope
            self.requests = []

        def list_engagements(self):
            self.requests.append("GET /v1/engagements")
            return [_engagement_record()]

        def get_engagement(self, identifier):
            self.requests.append(f"GET /v1/engagements/{identifier}")
            return {"data": _engagement_record(identifier)}

        def get_scope(self, identifier):
            self.requests.append(f"GET /v1/engagements/{identifier}/scope")
            if self.inaccessible_scope:
                raise IntegrationAPIError("permission_denied", "Not permitted.")
            return {
                "engagement_id": identifier,
                "vrt_version": "1.2",
                "in_scope": [
                    {
                        "id": "target-1",
                        "type": "website",
                        "value": "https://app.example.test",
                        "description": "web application",
                        "categories": ["web"],
                    }
                ],
                "out_of_scope": [
                    {
                        "type": "website",
                        "value": "https://admin.example.test",
                        "reason": "Excluded",
                    }
                ],
                "vrt_exclusions": [
                    {
                        "id": "exclusion-1",
                        "exclusion_type": "conditional",
                        "vrt_ids": [{"id": "v1"}],
                        "all_targets": True,
                        "notes": "Only with permission",
                    }
                ],
            }

        def get_brief(self, identifier):
            self.requests.append(f"GET /v1/engagements/{identifier}/brief")
            return {
                "version_id": "brief-v1",
                "description": "Policy text",
                "targets_overview": "Target overview",
                "additional_information": None,
                "reward_range": {"p1": {"min_cents": 1000}},
            }

        def list_brief_versions(self, identifier):
            self.requests.append(f"GET /v1/engagements/{identifier}/brief/versions")
            return [{"id": "brief-v1", "latest": True}]

        def list_announcements(self, identifier):
            self.requests.append(f"GET /v1/engagements/{identifier}/announcements")
            return [{"id": "announcement-1", "attributes": {"title": "Update"}}]

    def test_imports_scope_exclusions_policy_and_announcement_data_read_only(self):
        client = self._Client()
        connector = BugcrowdConnector(client_factory=lambda *_args: client)

        available = connector.available_programs("us", "Token x:y")
        self.assertEqual(available[0]["external_program_id"], "e-1")

        programs, warnings, seen = connector.sync_programs(
            "us", "Token x:y", selected_program_id="e-1"
        )

        program = programs[0]
        self.assertEqual(warnings, [])
        self.assertEqual(seen, {"e-1"})
        self.assertEqual(program.in_scope_assets[0]["asset_identifier"], "https://app.example.test")
        self.assertEqual(program.out_of_scope_assets[0]["asset_identifier"], "https://admin.example.test")
        self.assertEqual(program.scope_exclusions[0]["exclusion_type"], "conditional")
        self.assertEqual(program.policy, "Policy text\n\nTarget overview")
        self.assertIn("announcements", program.platform_metadata)
        self.assertEqual(program.scope_coverage["unsupported_assets"], "not_exposed")
        self.assertTrue(all(request.startswith("GET ") for request in client.requests))

    def test_unavailable_scope_preserves_previous_data_and_marks_it_unavailable(self):
        client = self._Client(inaccessible_scope=True)
        connector = BugcrowdConnector(client_factory=lambda *_args: client)
        old_asset = [{"asset_identifier": "old.example.test"}]

        programs, warnings, _seen = connector.sync_programs(
            "us",
            "Token x:y",
            previous_programs={
                "e-1": {
                    "in_scope_assets": old_asset,
                    "out_of_scope_assets": [],
                    "scope_exclusions": [],
                    "scope_type": "structured",
                }
            },
        )

        self.assertEqual(programs[0].scope_status, "unavailable")
        self.assertEqual(programs[0].in_scope_assets, old_asset)
        self.assertEqual(warnings[0]["code"], "permission_denied")

    def test_absent_active_engagement_is_rechecked_before_revocation(self):
        class InactiveClient(self._Client):
            def list_engagements(self):
                return []

            def get_engagement(self, identifier):
                self.requests.append(f"GET /v1/engagements/{identifier}")
                return {"data": _engagement_record(identifier, state="completed")}

        client = InactiveClient()
        connector = BugcrowdConnector(client_factory=lambda *_args: client)
        previous = {
            "e-old": {
                "in_scope_assets": [{"asset_identifier": "old.example.test"}],
                "out_of_scope_assets": [],
                "scope_type": "structured",
            }
        }

        programs, _warnings, seen = connector.sync_programs(
            "us", "Token x:y", previous_programs=previous
        )

        self.assertEqual(seen, {"e-old"})
        self.assertEqual(programs[0].external_program_id, "e-old")
        self.assertEqual(programs[0].access_status, "available")


class _MemoryCredentials:
    def __init__(self):
        self.values = {}

    def save(self, account, secret, *, integration_id="hackerone"):
        self.values[(integration_id, account)] = secret

    def read(self, account, *, integration_id="hackerone"):
        return self.values.get((integration_id, account))

    def delete(self, account, *, integration_id="hackerone"):
        self.values.pop((integration_id, account), None)


class _PersistenceConnector:
    integration_id = "bugcrowd"

    def __init__(self):
        self.scope_removed = False

    def definition(self):
        return IntegrationDefinition(
            integration_id="bugcrowd",
            name="Bugcrowd",
            category="Bug Bounty Platforms",
            description="Read-only integration test.",
            permissions=("read:engagement_list",),
        )

    def test_connection(self, _region, token):
        if token != "test-token":
            raise IntegrationAPIError("authentication_failed", "Invalid token.")

    def available_programs(self, _region, _token):
        return [
            {
                "external_program_id": "e-1",
                "handle": "sample",
                "name": "Sample Program",
                "program_url": "https://bugcrowd.com/engagements/sample",
            }
        ]

    def sync_programs(
        self,
        _region,
        _token,
        *,
        previous_programs=None,
        selected_program_id=None,
    ):
        in_scope = [] if self.scope_removed else ["api.example.test"]
        out_scope = ["api.example.test"] if self.scope_removed else []
        program = ImportedProgram(
            integration_id=self.integration_id,
            external_program_id="bc-program-1",
            source_record_id="engagement-1",
            handle="example-program",
            name="Example Program",
            program_url="https://bugcrowd.com/engagements/example-program",
            in_scope_assets=[
                {"asset_identifier": value, "source_record_id": "target-1"}
                for value in in_scope
            ],
            out_of_scope_assets=[
                {"asset_identifier": value, "source_record_id": "target-2"}
                for value in out_scope
            ],
            scope_exclusions=[{"exclusion_type": "conditional", "source_record_id": "vrt-1"}],
            scope_coverage={
                "in_scope": "available",
                "out_of_scope": "available",
                "scope_exclusions": "available",
                "unsupported_assets": "not_exposed",
            },
            scope_type="structured",
        )
        return [program], [], {"bc-program-1"}


class BugcrowdPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.temporary_directory.name) / "nubl.sqlite3")
        self.credentials = _MemoryCredentials()
        self.connector = _PersistenceConnector()
        self.service = IntegrationService(
            self.database,
            credential_store=self.credentials,
            connector=self.connector,
        )

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_sync_versions_scope_changes_without_authorizing_assets_or_leaking_secret(self):
        sentinel = "sentinel-bugcrowd-secret"
        self.service.connect("us", "test-token")
        self.credentials.save("eu", sentinel, integration_id="bugcrowd")
        first = self.service.sync_programs()
        second = self.service.sync_programs()
        program = self.service.programs()[0]

        self.assertEqual(first["programs_seen"], 1)
        self.assertEqual(second["programs_changed"], 0)
        self.assertEqual(program["version"], 1)
        self.assertEqual(program["content"]["scope_exclusions"][0]["exclusion_type"], "conditional")
        local_program_id = program["local_program_id"]
        self.assertEqual(self.database.assets(), [])
        with self.database.connect() as connection:
            local_platform = connection.execute(
                "SELECT platform FROM programs WHERE id=?", (local_program_id,)
            ).fetchone()["platform"]
            values = []
            tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            for table in tables:
                for row in connection.execute(
                    'SELECT * FROM "{}"'.format(table["name"].replace('"', '""'))
                ):
                    values.extend(str(value) for value in row if value is not None)
        self.assertEqual(local_platform, "Bugcrowd")
        self.assertNotIn(sentinel, "\n".join(values))

        self.database.add_asset(
            local_program_id, "domain", "api.example.test", "in_scope"
        )
        self.database.add_task_plan(
            "bugcrowd-plan",
            local_program_id,
            "scope-reference",
            1,
            "fingerprint",
            {
                "scope_assets": ["api.example.test"],
                "steps": [{"id": "step-1", "tool": "active_check"}],
            },
            status="approved",
        )
        self.connector.scope_removed = True
        changed = self.service.sync_programs()

        self.assertEqual(changed["reviews_created"], 1)
        self.assertTrue(
            self.database.integration_scope_blocked(
                local_program_id, "api.example.test"
            )
        )
        self.assertEqual(
            self.database.plan_step_states("bugcrowd-plan", 1)["step-1"]["state"],
            "stopped",
        )

    def test_disconnect_removes_only_bugcrowd_credential(self):
        self.service.connect("us", "test-token")
        self.credentials.save("researcher", "h1-token", integration_id="hackerone")

        self.service.disconnect()

        self.assertNotIn(("bugcrowd", "us"), self.credentials.values)
        self.assertEqual(
            self.credentials.values[("hackerone", "researcher")], "h1-token"
        )
        self.assertEqual(self.service.status()["status"], "disconnected")


if __name__ == "__main__":
    unittest.main()
