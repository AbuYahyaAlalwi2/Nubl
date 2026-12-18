import base64
import io
import json
import tempfile
import unittest
import urllib.error
from dataclasses import replace
from pathlib import Path

from core.integrations.hackerone import (
    HackerOneAPIClient,
    HackerOneAPIError,
    HackerOneConnector,
)
from core.integrations.models import ImportedProgram, IntegrationDefinition
from core.integrations.repository import IntegrationRepository
from core.integrations.service import IntegrationOperationError, IntegrationService
from orchestrator import ScopeGuard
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


class _MemoryCredentials:
    def __init__(self):
        self.values = {}

    def save(self, username, secret, *, integration_id="hackerone"):
        self.values[(integration_id, username)] = secret

    def read(self, username, *, integration_id="hackerone"):
        return self.values.get((integration_id, username))

    def delete(self, username, *, integration_id="hackerone"):
        self.values.pop((integration_id, username), None)


class _Connector:
    integration_id = "hackerone"

    def __init__(self, *, failure=None):
        self.failure = failure

    def definition(self):
        return IntegrationDefinition(
            integration_id="hackerone",
            name="HackerOne",
            category="Bug Bounty Platforms",
            description="Read-only test connector.",
        )

    def test_connection(self, _username, _token):
        if self.failure:
            raise self.failure
        return {"username": "researcher"}

    def available_programs(self, _username, _token):
        return []

    def sync_programs(
        self,
        _username,
        _token,
        *,
        previous_programs=None,
        selected_program_id=None,
    ):
        if self.failure:
            raise self.failure
        return [], [], set()


class HackerOneClientTests(unittest.TestCase):
    def test_basic_auth_and_get_only(self):
        opener = _QueueOpener([_Response({"data": {"attributes": {"username": "r"}}})])
        client = HackerOneAPIClient(
            "researcher-handle", "secret-value", opener=opener, max_retries=0
        )

        result = client.test_connection()

        request, timeout = opener.requests[0]
        self.assertEqual(result["username"], "r")
        self.assertEqual(request.method, "GET")
        self.assertEqual(
            request.get_header("Authorization"),
            "Basic "
            + base64.b64encode(b"researcher-handle:secret-value").decode("ascii"),
        )
        self.assertGreater(timeout, 0)

    def test_basic_auth_trims_copied_token_whitespace(self):
        opener = _QueueOpener([_Response({"data": {"attributes": {"username": "r"}}})])
        client = HackerOneAPIClient(
            " researcher-handle\r\n",
            " secret-value \n",
            opener=opener,
            max_retries=0,
        )

        client.test_connection()

        request, _timeout = opener.requests[0]
        self.assertEqual(
            request.get_header("Authorization"),
            "Basic "
            + base64.b64encode(b"researcher-handle:secret-value").decode("ascii"),
        )

    def test_authentication_and_permission_errors_are_distinct(self):
        for status, expected_code in ((401, "authentication_failed"), (403, "permission_denied")):
            error = urllib.error.HTTPError(
                "https://api.hackerone.com/v1/hackers/me",
                status,
                "request failed",
                {},
                io.BytesIO(b""),
            )
            client = HackerOneAPIClient(
                "researcher",
                "token",
                opener=_QueueOpener([error]),
                max_retries=0,
            )
            with self.subTest(status=status):
                with self.assertRaises(HackerOneAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, expected_code)

    def test_timeout_and_network_errors_are_safe(self):
        for failure, expected_code in (
            (TimeoutError(), "timeout"),
            (urllib.error.URLError("offline"), "network_unavailable"),
        ):
            client = HackerOneAPIClient(
                "researcher",
                "token",
                opener=_QueueOpener([failure]),
                max_retries=0,
            )
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(HackerOneAPIError) as raised:
                    client.test_connection()
                self.assertEqual(raised.exception.code, expected_code)
                self.assertNotIn("token", str(raised.exception))

    def test_rate_limit_retries_using_retry_after(self):
        limited = urllib.error.HTTPError(
            "https://api.hackerone.com/v1/hackers/me",
            429,
            "rate limited",
            {"Retry-After": "3"},
            io.BytesIO(b""),
        )
        delays = []
        opener = _QueueOpener(
            [limited, _Response({"data": {"attributes": {"username": "r"}}})]
        )
        client = HackerOneAPIClient(
            "researcher",
            "token",
            opener=opener,
            max_retries=1,
            sleeper=delays.append,
        )

        client.test_connection()

        self.assertEqual(delays, [3.0])
        self.assertEqual(len(opener.requests), 2)

    def test_program_collection_paginates(self):
        first_page = [
            {"id": str(index), "attributes": {"handle": f"program-{index}"}}
            for index in range(100)
        ]
        second_page = [{"id": "100", "attributes": {"handle": "program-100"}}]
        opener = _QueueOpener(
            [_Response({"data": first_page}), _Response({"data": second_page})]
        )
        client = HackerOneAPIClient(
            "researcher", "token", opener=opener, max_retries=0
        )

        records = client.list_programs()

        self.assertEqual(len(records), 101)
        self.assertEqual(len(opener.requests), 2)
        self.assertIn("page%5Bnumber%5D=2", opener.requests[1][0].full_url)

    def test_denied_scope_endpoint_preserves_old_scope_and_marks_unavailable(self):
        class FakeClient:
            def list_programs(self):
                return [
                    {
                        "id": "123",
                        "attributes": {"handle": "example", "name": "Example"},
                    }
                ]

            def get_program(self, _handle):
                return {
                    "data": {
                        "id": "123",
                        "attributes": {
                            "handle": "example",
                            "name": "Example",
                            "open_scope": False,
                        },
                    }
                }

            def get_program_collection(self, _handle, collection):
                if collection == "structured_scopes":
                    raise HackerOneAPIError(
                        "permission_denied", "Permission denied."
                    )
                return []

        old_scope = [
            {
                "asset_identifier": "api.example.com",
                "eligible_for_submission": True,
            }
        ]
        connector = HackerOneConnector(
            client_factory=lambda _username, _token: FakeClient()
        )

        available = connector.available_programs("researcher", "token")
        self.assertEqual(available[0]["external_program_id"], "123")

        imported, warnings, _seen_ids = connector.sync_programs(
            "researcher",
            "token",
            previous_programs={
                "123": {
                    "in_scope_assets": old_scope,
                    "out_of_scope_assets": [],
                    "unclassified_assets": [],
                    "scope_type": "structured",
                }
            },
            selected_program_id="123",
        )

        self.assertEqual(imported[0].scope_status, "unavailable")
        self.assertEqual(imported[0].in_scope_assets, old_scope)
        self.assertEqual(warnings[0]["code"], "permission_denied")

    def test_researcher_program_authentication_does_not_invalidate_connection(self):
        record = {
            "id": "123",
            "attributes": {
                "handle": "airtable",
                "name": "Airtable",
                "policy": "Only test staging.airtable.com.",
                "offers_bounties": True,
            },
        }

        class FakeClient:
            def test_connection(self):
                return {"username": "researcher"}

            def list_programs(self):
                return [record]

            def get_program(self, _handle):
                raise HackerOneAPIError(
                    "authentication_failed",
                    "Authentication failed.",
                    status=401,
                )

            def get_program_collection(self, _handle, _collection):
                raise AssertionError("Scope collections must not be queried.")

        connector = HackerOneConnector(
            client_factory=lambda _username, _token: FakeClient()
        )
        credentials = _MemoryCredentials()
        with tempfile.TemporaryDirectory() as directory:
            database = Database(Path(directory) / "nubl.sqlite3")
            service = IntegrationService(
                database,
                credential_store=credentials,
                connector=connector,
            )
            service.connect("researcher", "test-token")

            result = service.sync_selected_program("123")
            imported = service.programs()[0]

            self.assertEqual(result["programs_seen"], 1)
            self.assertEqual(result["warnings"], 1)
            self.assertEqual(service.status()["status"], "connected")
            self.assertEqual(imported["access_status"], "available")
            self.assertEqual(imported["scope_status"], "unavailable")
            self.assertEqual(
                imported["content"]["policy"], record["attributes"]["policy"]
            )
            self.assertEqual(imported["content"]["in_scope_assets"], [])


class IntegrationPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "nubl.sqlite3"
        self.database = Database(self.database_path)
        self.repository = IntegrationRepository(self.database)

    def tearDown(self):
        self.temporary_directory.cleanup()

    @staticmethod
    def _program(
        *,
        in_scope=("api.example.com",),
        out_of_scope=("admin.example.com",),
        unclassified=(),
        synced_at="2025-01-01T00:00:00+00:00",
    ):
        return ImportedProgram(
            integration_id="hackerone",
            external_program_id="123",
            source_record_id="123",
            handle="example",
            name="Example Program",
            program_url="https://hackerone.com/example",
            policy="Program policy",
            in_scope_assets=[
                {
                    "asset_identifier": value,
                    "asset_type": "URL",
                    "eligible_for_submission": True,
                    "source_record_id": "scope-" + value,
                }
                for value in in_scope
            ],
            out_of_scope_assets=[
                {
                    "asset_identifier": value,
                    "asset_type": "URL",
                    "eligible_for_submission": False,
                    "source_record_id": "scope-" + value,
                }
                for value in out_of_scope
            ],
            unclassified_assets=[
                {
                    "asset_identifier": value,
                    "asset_type": "URL",
                    "eligible_for_submission": None,
                    "source_record_id": "scope-" + value,
                }
                for value in unclassified
            ],
            scope_type="structured",
            restrictions=[{"category": "test", "description": "example"}],
            rewards={"offers_bounties": True},
            last_synced_at=synced_at,
            data_provenance={"source": "HackerOne Hacker API"},
        )

    def test_repeated_sync_does_not_duplicate_program_or_version(self):
        first = self.repository.store_program(self._program())
        second = self.repository.store_program(
            self._program(synced_at="2025-01-02T00:00:00+00:00")
        )

        programs = self.repository.program_snapshots("hackerone")
        with self.database.connect() as connection:
            local_count = connection.execute(
                "SELECT COUNT(*) FROM programs"
            ).fetchone()[0]
            version_count = connection.execute(
                "SELECT COUNT(*) FROM integration_program_versions"
            ).fetchone()[0]
        self.assertEqual(first["version"], 1)
        self.assertFalse(second["changed"])
        self.assertEqual(len(programs), 1)
        self.assertEqual(local_count, 1)
        self.assertEqual(version_count, 1)

    def test_import_never_authorizes_assets_and_scope_changes_block_tasks(self):
        imported = self._program()
        first = self.repository.store_program(imported)
        local_id = first["local_program_id"]
        self.database.add_asset(
            local_id, "domain", "api.example.com", "in_scope"
        )
        self.database.add_asset(
            local_id, "domain", "admin.example.com", "in_scope"
        )
        self.database.add_task_plan(
            "plan-1",
            local_id,
            "scope-reference",
            1,
            "fingerprint",
            {
                "scope_assets": ["admin.example.com"],
                "steps": [{"id": "step-1", "tool": "active_check"}],
            },
            status="approved",
        )

        guard = ScopeGuard()
        self.assertTrue(
            guard.validate_asset(local_id, "admin.example.com", self.database)
            .allowed
            is False
        )
        self.assertTrue(
            guard.validate_asset(local_id, "api.example.com", self.database).allowed
        )
        self.assertEqual(self.database.assets()[0]["program_id"], local_id)
        self.assertEqual(
            sum(1 for item in self.database.assets() if item["program_id"] == local_id),
            2,
        )

        changed = self._program(
            in_scope=(),
            out_of_scope=("admin.example.com", "api.example.com"),
            synced_at="2025-01-03T00:00:00+00:00",
        )
        result = self.repository.store_program(changed)

        self.assertEqual(result["version"], 2)
        self.assertTrue(result["review_created"])
        self.assertTrue(
            self.database.integration_scope_blocked(local_id, "api.example.com")
        )
        states = self.database.plan_step_states("plan-1", 1)
        self.assertEqual(states["step-1"]["state"], "stopped")
        reviews = self.repository.reviews("hackerone")
        self.assertEqual(reviews[0]["status"], "pending")
        self.assertIn("api.example.com", json.dumps(reviews[0]["changes"]))

    def test_unavailable_program_blocks_all_linked_assets(self):
        result = self.repository.store_program(self._program())
        local_id = result["local_program_id"]
        self.repository.mark_unseen_programs_unavailable("hackerone", set())
        self.assertTrue(
            self.database.integration_scope_blocked(local_id, "api.example.com")
        )

    def test_disconnect_or_rejected_saved_token_blocks_cached_scope(self):
        credentials = _MemoryCredentials()
        connector = _Connector()
        service = IntegrationService(
            self.database,
            credential_store=credentials,
            connector=connector,
        )
        service.connect("researcher", "temporary-token")
        stored = self.repository.store_program(self._program())
        local_id = stored["local_program_id"]
        self.assertFalse(
            self.database.integration_scope_blocked(local_id, "api.example.com")
        )

        service.disconnect()
        self.assertTrue(
            self.database.integration_scope_blocked(local_id, "api.example.com")
        )

        connector = _Connector()
        service = IntegrationService(
            self.database,
            credential_store=credentials,
            connector=connector,
        )
        service.connect("researcher", "replacement-token")
        connector.failure = HackerOneAPIError(
            "authentication_failed", "Authentication failed."
        )
        with self.assertRaises(IntegrationOperationError):
            service.test_connection()
        self.assertEqual(service.status()["status"], "error")
        self.assertTrue(
            self.database.integration_scope_blocked(local_id, "api.example.com")
        )

    def test_scope_block_release_requires_current_scope_and_review(self):
        first = self.repository.store_program(self._program())
        changed = self.repository.store_program(
            self._program(
                in_scope=(),
                out_of_scope=("api.example.com",),
                synced_at="2025-01-03T00:00:00+00:00",
            )
        )
        block = self.repository.scope_blocks(changed["integration_program_id"])[0]
        self.assertFalse(self.repository.set_scope_block(block["id"], False))

        self.repository.store_program(
            self._program(
                in_scope=("api.example.com",),
                out_of_scope=(),
                synced_at="2025-01-04T00:00:00+00:00",
            )
        )
        reviews = self.repository.reviews("hackerone")
        for review in reviews:
            self.repository.review_scope_change(review["id"])

        self.assertTrue(self.repository.set_scope_block(block["id"], False))
        self.assertFalse(
            self.database.integration_scope_blocked(
                first["local_program_id"], "api.example.com"
            )
        )

    def test_policy_change_blocks_assets_until_review_and_manual_release(self):
        first = self.repository.store_program(self._program())
        changed_program = replace(
            self._program(synced_at="2025-01-02T00:00:00+00:00"),
            policy="Updated program policy",
        )

        updated = self.repository.store_program(changed_program)

        self.assertTrue(updated["review_created"])
        self.assertTrue(
            self.database.integration_scope_blocked(
                first["local_program_id"], "api.example.com"
            )
        )
        block = next(
            item
            for item in self.repository.scope_blocks(updated["integration_program_id"])
            if item["asset_identifier"] == "api.example.com"
        )
        self.assertEqual(block["reason"], "review_required:policy_changed")

        review = self.repository.reviews("hackerone")[0]
        self.assertTrue(self.repository.review_scope_change(review["id"]))
        self.assertTrue(
            self.database.integration_scope_blocked(
                first["local_program_id"], "api.example.com"
            )
        )
        self.assertTrue(self.repository.set_scope_block(block["id"], False))
        self.assertFalse(
            self.database.integration_scope_blocked(
                first["local_program_id"], "api.example.com"
            )
        )

    def test_secret_is_kept_out_of_sqlite_logs_and_removed_on_disconnect(self):
        secret = "sentinel-hackerone-token"
        credentials = _MemoryCredentials()
        service = IntegrationService(
            self.database,
            credential_store=credentials,
            connector=_Connector(),
        )

        service.connect("researcher", secret)
        service.test_connection()
        service.disconnect()

        with self.database.connect() as connection:
            tables = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            ]
            values = []
            for table in tables:
                for row in connection.execute(
                    "SELECT * FROM {}".format('"{}"'.format(table.replace('"', '""')))
                ):
                    values.extend(str(value) for value in row if value is not None)
        self.assertNotIn(secret, "\n".join(values))
        self.assertEqual(credentials.values, {})
        self.assertEqual(service.status()["status"], "disconnected")

    def test_failed_integration_does_not_break_local_database(self):
        credentials = _MemoryCredentials()
        connector = _Connector(
            failure=HackerOneAPIError(
                "network_unavailable", "HackerOne could not be reached."
            )
        )
        service = IntegrationService(
            self.database,
            credential_store=credentials,
            connector=connector,
        )
        with self.assertRaises(IntegrationOperationError):
            service.connect("researcher", "valid-test-token")
        program_id = self.database.add_program("Local program")
        self.assertEqual(self.database.programs()[0]["id"], program_id)

    def test_available_list_is_read_only_and_selected_sync_stores_one_program(self):
        first = self._program()
        second = replace(
            first,
            external_program_id="456",
            source_record_id="456",
            handle="second",
            name="Second Program",
        )

        class SelectionConnector(_Connector):
            def __init__(self):
                super().__init__()
                self.selected_ids = []

            def available_programs(self, _username, _token):
                return [
                    {"external_program_id": program.external_program_id,
                     "handle": program.handle,
                     "name": program.name,
                     "program_url": program.program_url}
                    for program in (first, second)
                ]

            def sync_programs(
                self,
                _username,
                _token,
                *,
                previous_programs=None,
                selected_program_id=None,
            ):
                self.selected_ids.append(selected_program_id)
                program = next(
                    item
                    for item in (first, second)
                    if item.external_program_id == selected_program_id
                )
                return [program], [], {selected_program_id}

        credentials = _MemoryCredentials()
        connector = SelectionConnector()
        service = IntegrationService(
            self.database, credential_store=credentials, connector=connector
        )
        service.connect("researcher", "test-token")

        available = service.available_programs()

        self.assertEqual(len(available), 2)
        self.assertEqual(service.programs(), [])
        self.assertEqual(
            service.sync_selected_program("456"),
            {
                "programs_seen": 1,
                "programs_changed": 1,
                "reviews_created": 0,
                "warnings": 0,
            },
        )
        self.assertEqual(connector.selected_ids, ["456"])
        self.assertEqual(
            [row["external_program_id"] for row in service.programs()], ["456"]
        )

        service.sync_selected_program("456")
        self.assertEqual(len(service.programs()), 1)
        self.assertEqual(
            service.programs()[0]["version"], 1
        )


if __name__ == "__main__":
    unittest.main()
