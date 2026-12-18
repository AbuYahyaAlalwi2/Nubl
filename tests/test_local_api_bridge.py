import http.client
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from core.integrations.models import BUG_BOUNTY_INTEGRATION_IDS, ImportedProgram
from core.integrations.repository import IntegrationRepository, utc_now
from core.integrations.service import IntegrationOperationError
from core.local_api_bridge import LocalApiBridge
from storage import Database


class LocalApiBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Bridge fixture", "Local")
        self.db.add_asset(
            self.program_id,
            "domain",
            "in.example.test",
            "in_scope",
        )
        self.bridge = LocalApiBridge(self.db)
        self.connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.bridge.port,
            timeout=5,
        )

    def tearDown(self):
        self.connection.close()
        self.bridge.stop()
        self.temporary.cleanup()

    def request(
        self,
        method,
        path,
        body=None,
        token=True,
        origin=True,
        host=None,
        extra_headers=None,
    ):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + self.bridge._token
        if origin:
            headers["Origin"] = (
                origin if isinstance(origin, str) else self.bridge.url.rstrip("/")
            )
        if body is not None:
            encoded = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded))
        else:
            encoded = None
        if host is not None:
            headers["Host"] = host
        headers.update(extra_headers or {})
        self.connection.request(method, path, body=encoded, headers=headers)
        response = self.connection.getresponse()
        self.last_headers = response.headers
        data = response.read()
        return response.status, response.getheader("Content-Type"), data

    def test_api_is_loopback_only_and_requires_session_token(self):
        self.assertEqual(self.bridge._server.server_address[0], "127.0.0.1")
        self.assertGreater(self.bridge.port, 0)
        status, _content_type, _data = self.request(
            "GET",
            "/api/programs",
            token=False,
        )
        self.assertEqual(status, 401)

        status, _content_type, _data = self.request(
            "GET",
            "/api/programs",
            host=f"localhost:{self.bridge.port}",
        )
        self.assertEqual(status, 400)

    def test_bridge_only_serves_authenticated_api_not_legacy_pages(self):
        status, _content_type, body = self.request("GET", "/api/programs")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)[0]["name"], "Bridge fixture")

        status, _content_type, body = self.request(
            "GET",
            f"/api/scope?program_id={self.program_id}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)[0]["status"], "in_scope")

        for path in ("/", "/nubl/", "/open-asm/", "/ui_web/index.html"):
            status, _content_type, _body = self.request(
                "GET",
                path,
                token=False,
                origin=False,
            )
            self.assertEqual(status, 404, path)

        status, _content_type, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["network_enabled"])

    def test_opportunity_profiles_endpoint_returns_active_versioned_constitution(self):
        status, _content_type, body = self.request(
            "GET",
            "/api/opportunity-profiles",
        )
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["profile"]["profile_id"], "saudi-web-api")
        self.assertTrue(payload["profile"]["is_active"])
        self.assertEqual(payload["profile"]["version"], 1)
        self.assertEqual(payload["profile"]["config"]["weights"]["competition"], 25)
        self.assertEqual(payload["profiles"][0]["profile_id"], "saudi-web-api")

    def test_constitution_versions_can_be_restored_as_a_new_active_version(self):
        status, _content_type, body = self.request(
            "GET",
            "/api/opportunity-profiles",
        )
        self.assertEqual(status, 200)
        config = json.loads(body)["profile"]["config"]
        config["weights"]["competition"] = 20
        config["weights"]["scope_fit"] = 25
        status, _content_type, body = self.request(
            "POST",
            "/api/opportunity-profiles",
            {"profile_id": "saudi-web-api", "config": config},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["version"], 2)

        status, _content_type, body = self.request(
            "GET",
            "/api/opportunity-profiles/versions?profile_id=saudi-web-api",
        )
        self.assertEqual(status, 200)
        versions = json.loads(body)["versions"]
        self.assertEqual([item["version"] for item in versions], [1, 2])

        status, _content_type, body = self.request(
            "POST",
            "/api/opportunity-profiles/restore",
            {"profile_id": "saudi-web-api", "version": 1},
        )
        self.assertEqual(status, 200)
        restored = json.loads(body)
        self.assertEqual(restored["version"], 3)
        self.assertTrue(restored["is_active"])
        self.assertEqual(restored["config"]["weights"]["competition"], 25)

    def test_integration_status_is_authenticated_and_contains_no_credentials(self):
        repository = IntegrationRepository(self.db)
        repository.save_connection(
            "hackerone",
            "Bug Bounty Platforms",
            "researcher-name-must-not-be-returned",
        )
        repository.set_test_result(
            "hackerone",
            False,
            "authentication_failed",
            "secret-token-must-not-be-returned",
        )
        repository.save_connection(
            "bugcrowd",
            "Bug Bounty Platforms",
            "us",
        )
        repository.set_test_result("bugcrowd", True)
        repository.record_error(
            "yeswehack",
            "permission_denied",
            "private failure detail must not be returned",
        )

        status, _content_type, _body = self.request(
            "GET",
            "/api/integrations/status",
            token=False,
            origin="http://127.0.0.1:3000",
        )
        self.assertEqual(status, 401)

        status, _content_type, body = self.request(
            "GET",
            "/api/integrations/status",
            origin="http://127.0.0.1:3000",
        )

        self.assertEqual(status, 200)
        self.assertEqual(
            self.last_headers.get("Access-Control-Allow-Origin"),
            "http://127.0.0.1:3000",
        )
        payload = json.loads(body)
        self.assertEqual(
            [item["integration_id"] for item in payload["integrations"]],
            list(BUG_BOUNTY_INTEGRATION_IDS),
        )
        statuses = {
            item["integration_id"]: item for item in payload["integrations"]
        }
        self.assertEqual(statuses["hackerone"]["status"], "error")
        self.assertEqual(
            statuses["hackerone"]["last_error_code"], "authentication_failed"
        )
        self.assertEqual(statuses["bugcrowd"]["status"], "connected")
        self.assertTrue(statuses["bugcrowd"]["last_test_at"])
        self.assertEqual(statuses["yeswehack"]["status"], "error")
        self.assertEqual(
            statuses["yeswehack"]["last_error_code"], "permission_denied"
        )
        self.assertEqual(statuses["intigriti"]["status"], "disconnected")
        response_text = body.decode("utf-8")
        self.assertNotIn("researcher-name-must-not-be-returned", response_text)
        self.assertNotIn("secret-token-must-not-be-returned", body.decode("utf-8"))
        self.assertNotIn(
            "private failure detail must not be returned", response_text
        )

    def test_integration_actions_test_real_connection_and_disconnect(self):
        class FakeIntegrationService:
            def __init__(self):
                self.test_calls = 0
                self.disconnect_calls = 0

            def test_connection(self):
                self.test_calls += 1
                return {"connected": True}

            def disconnect(self):
                self.disconnect_calls += 1

        service = FakeIntegrationService()
        self.bridge.register_integration_services({"hackerone": service})
        status, _content_type, _body = self.request(
            "POST",
            "/api/integrations/test",
            {"integration_id": "hackerone"},
            token=False,
        )
        self.assertEqual(status, 401)

        status, _content_type, body = self.request(
            "POST",
            "/api/integrations/test",
            {"integration_id": "hackerone"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["connected"])
        self.assertEqual(service.test_calls, 1)

        status, _content_type, body = self.request(
            "POST",
            "/api/integrations/disconnect",
            {"integration_id": "hackerone"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["disconnected"])
        self.assertEqual(service.disconnect_calls, 1)

    def test_hackerone_connect_uses_researcher_username_and_never_returns_token(self):
        class FakeIntegrationService:
            def __init__(self):
                self.connect_calls = []

            def connect(self, username, token):
                self.connect_calls.append((username, token))
                return {"status": "connected", "username": username}

        service = FakeIntegrationService()
        self.bridge.register_integration_services({"hackerone": service})

        status, _content_type, body = self.request(
            "POST",
            "/api/integrations/connect",
            {
                "integration_id": "hackerone",
                "username": " researcher-handle ",
                "api_token": " do-not-return-this-token ",
            },
        )

        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["connected"])
        self.assertNotIn("do-not-return-this-token", body.decode("utf-8"))
        self.assertEqual(
            service.connect_calls,
            [("researcher-handle", "do-not-return-this-token")],
        )

    def test_hackerone_connect_accepts_legacy_token_identifier_field(self):
        class FakeIntegrationService:
            def __init__(self):
                self.connect_calls = []

            def connect(self, username, token):
                self.connect_calls.append((username, token))
                return {"status": "connected", "username": username}

        service = FakeIntegrationService()
        self.bridge.register_integration_services({"hackerone": service})

        status, _content_type, _body = self.request(
            "POST",
            "/api/integrations/connect",
            {
                "integration_id": "hackerone",
                "api_token_identifier": " legacy-researcher ",
                "api_token": " token ",
            },
        )

        self.assertEqual(status, 200)
        self.assertEqual(service.connect_calls, [("legacy-researcher", "token")])

    def test_integration_connect_rejects_invalid_bugcrowd_region(self):
        class FakeIntegrationService:
            def connect(self, *_args):
                raise AssertionError("invalid input must not reach connector")

        self.bridge.register_integration_services({"bugcrowd": FakeIntegrationService()})
        status, _content_type, _body = self.request(
            "POST",
            "/api/integrations/connect",
            {
                "integration_id": "bugcrowd",
                "region": "unknown",
                "api_token": "token",
            },
        )
        self.assertEqual(status, 400)

    def test_program_scope_endpoint_keeps_asset_categories_separate(self):
        class FakeIntegrationService:
            def programs(self):
                return [
                    {
                        "external_program_id": "ext-1",
                        "name": "Example Program",
                        "program_url": "https://example.test",
                        "access_status": "available",
                        "scope_status": "available",
                        "last_synced_at": "2026-12-17T00:00:00+00:00",
                        "content": {
                            "in_scope_assets": ["api.example.test"],
                            "out_of_scope_assets": ["admin.example.test"],
                            "scope_exclusions": ["billing endpoints"],
                            "unsupported_assets": ["mobile app"],
                            "unknown_scope_assets": ["*.example.test"],
                            "unclassified_assets": [],
                            "data_provenance": {"source": "researcher API"},
                        },
                    }
                ]

        self.bridge.register_integration_services(
            {"hackerone": FakeIntegrationService()}
        )
        status, _content_type, body = self.request(
            "GET",
            "/api/integrations/program-scope",
        )
        self.assertEqual(status, 200)
        assets = json.loads(body)["assets"]
        self.assertEqual(
            [asset["scope_category"] for asset in assets],
            [
                "in_scope_assets",
                "out_of_scope_assets",
                "scope_exclusions",
                "unsupported_assets",
                "unknown_scope_assets",
            ],
        )
        self.assertEqual(
            [asset["asset_identifier"] for asset in assets],
            [
                "api.example.test",
                "admin.example.test",
                "billing endpoints",
                "mobile app",
                "*.example.test",
            ],
        )

    def test_integration_action_does_not_return_connector_secrets(self):
        class FakeIntegrationService:
            def test_connection(self):
                raise IntegrationOperationError(
                    "authentication_failed",
                    "secret credential detail",
                )

        self.bridge.register_integration_services({"hackerone": FakeIntegrationService()})
        status, _content_type, body = self.request(
            "POST",
            "/api/integrations/test",
            {"integration_id": "hackerone"},
        )
        self.assertEqual(status, 502)
        payload = json.loads(body)
        self.assertEqual(payload["error"], "authentication_failed")
        self.assertNotIn("secret", payload["message"])
        self.assertNotIn("secret", body.decode("utf-8"))

    def test_cors_preflight_is_limited_to_local_app_origin(self):
        self.connection.request(
            "OPTIONS",
            "/api/programs",
            headers={
                "Host": f"127.0.0.1:{self.bridge.port}",
                "Origin": self.bridge.url.rstrip("/"),
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
        response = self.connection.getresponse()
        response.read()
        self.assertEqual(response.status, 204)
        self.assertEqual(
            response.getheader("Access-Control-Allow-Origin"),
            self.bridge.url.rstrip("/"),
        )

        self.connection.request(
            "OPTIONS",
            "/api/programs",
            headers={
                "Host": f"127.0.0.1:{self.bridge.port}",
                "Origin": "http://127.0.0.1:3000",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        response = self.connection.getresponse()
        response.read()
        self.assertEqual(response.status, 204)
        self.assertEqual(
            response.getheader("Access-Control-Allow-Origin"),
            "http://127.0.0.1:3000",
        )

        status, _content_type, _body = self.request(
            "GET",
            "/api/programs",
            origin="https://attacker.invalid",
        )
        self.assertEqual(status, 403)

        status, _content_type, _body = self.request(
            "GET",
            "/api/programs",
            origin="http://localhost:3000",
        )
        self.assertEqual(status, 403)

    def test_local_dictionary_endpoint_serves_selected_language_and_fallback(self):
        ui_root = self.root / "ui"
        for language, value in (("en", "Home"), ("ar", "الرئيسية")):
            locale = ui_root / "i18n" / language
            locale.mkdir(parents=True)
            (locale / "shell.json").write_text(
                json.dumps({"nav.home": value}, ensure_ascii=False),
                encoding="utf-8",
            )
        bridge = LocalApiBridge(self.db, open_asm_ui_root=ui_root)
        connection = http.client.HTTPConnection("127.0.0.1", bridge.port, timeout=5)
        try:
            headers = {
                "Host": f"127.0.0.1:{bridge.port}",
                "Origin": bridge.url.rstrip("/"),
            }
            connection.request("GET", "/api/i18n/languages", headers=headers)
            response = connection.getresponse()
            languages = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertEqual(languages, ["ar", "en", "es", "it", "ja", "ko", "ru", "vi", "zh"])

            connection.request("GET", "/api/i18n/ar", headers=headers)
            response = connection.getresponse()
            dictionary = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertEqual(dictionary["dictionaries"]["shell"]["nav.home"], "الرئيسية")
            self.assertEqual(dictionary["dictionaries"]["shell"]["auth.headline"], "أعمالك الأمنية")

            connection.request("GET", "/api/i18n/en", headers=headers)
            response = connection.getresponse()
            dictionary = json.loads(response.read())
            self.assertEqual(dictionary["dictionaries"]["shell"]["nav.home"], "Home")
            self.assertEqual(dictionary["dictionaries"]["shell"]["auth.headline"], "Your security work")
        finally:
            connection.close()
            bridge.stop()

        status, _content_type, _body = self.request(
            "GET",
            "/api/programs",
            origin=self.bridge.url.rstrip("/"),
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.last_headers.get("Access-Control-Allow-Origin"),
            self.bridge.url.rstrip("/"),
        )

    def test_native_console_can_create_program_assets_and_candidate_findings(self):
        status, _content_type, body = self.request(
            "POST",
            "/api/programs",
            {
                "name": "New local program",
                "platform": "Test",
                "policy_url": "https://example.test/policy",
            },
            origin=self.bridge.url.rstrip("/"),
        )
        self.assertEqual(status, 201)
        program_id = json.loads(body)["id"]

        status, _content_type, body = self.request(
            "POST",
            "/api/scope",
            {
                "program_id": program_id,
                "kind": "domain",
                "value": "review.example.test",
                "status": "review",
            },
            origin=self.bridge.url.rstrip("/"),
        )
        self.assertEqual(status, 201)

        status, _content_type, body = self.request(
            "POST",
            "/api/findings",
            {
                "program_id": program_id,
                "title": "Unverified observation",
                "description": "Manual note",
            },
            origin=self.bridge.url.rstrip("/"),
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(body)["status"], "candidate")
        self.assertEqual(self.db.findings()[0]["status"], "candidate")

        status, _content_type, body = self.request(
            "GET",
            f"/api/evidence?program_id={program_id}",
            origin=self.bridge.url.rstrip("/"),
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), [])

    def test_chat_runs_only_allowlisted_local_commands_and_persists_messages(self):
        status, _content_type, body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "اعرض البرامج",
                "program_id": self.program_id,
            },
        )
        result = json.loads(body)
        self.assertEqual(status, 200)
        self.assertFalse(result["network_enabled"])
        self.assertIn("Bridge fixture", result["answer"])
        self.assertEqual(
            len(self.db.conversation_messages(result["conversation_id"])), 2
        )

        status, _content_type, body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "نفذ الأمر بحرية",
                "program_id": self.program_id,
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("لم يُرسل الأمر إلى نموذج", json.loads(body)["error"])

    def test_state_change_waits_for_one_use_human_approval(self):
        status, _content_type, body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "صف المكرر",
                "program_id": self.program_id,
            },
        )
        self.assertEqual(status, 202)
        approval_id = json.loads(body)["approval_id"]

        status, _content_type, body = self.request(
            "POST",
            f"/api/approvals/{approval_id}",
            {"approved": False},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "cancelled")

        status, _content_type, body = self.request(
            "POST",
            f"/api/approvals/{approval_id}",
            {"approved": True},
        )
        self.assertEqual(status, 404)
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_approved_quarantine_executes_via_registered_local_tool(self):
        status, _content_type, body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "صف المكرر",
                "program_id": self.program_id,
            },
        )
        self.assertEqual(status, 202)
        approval_id = json.loads(body)["approval_id"]

        status, _content_type, body = self.request(
            "POST",
            f"/api/approvals/{approval_id}",
            {"approved": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "completed")
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_post_requires_same_origin_and_wrong_host_is_refused(self):
        status, _content_type, _body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "اعرض البرامج",
                "program_id": self.program_id,
            },
            origin=False,
        )
        self.assertEqual(status, 403)

        status, _content_type, _body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "اعرض البرامج",
                "program_id": self.program_id,
            },
            origin=True,
            host=f"localhost:{self.bridge.port}",
        )
        self.assertEqual(status, 400)

    def test_tasks_approvals_plan_and_report_endpoints(self):
        status, _content_type, body = self.request(
            "POST",
            "/api/chat",
            {
                "message": "صف المكرر",
                "program_id": self.program_id,
            },
        )
        self.assertEqual(status, 202)
        approval_id = json.loads(body)["approval_id"]

        status, _content_type, body = self.request(
            "GET",
            f"/api/approvals?program_id={self.program_id}",
        )
        self.assertEqual(status, 200)
        approvals = json.loads(body)
        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0]["id"], approval_id)

        status, _content_type, body = self.request(
            "POST",
            f"/api/approvals/{approval_id}",
            {"approved": True},
        )
        self.assertEqual(status, 200)

        status, _content_type, body = self.request("GET", "/api/tasks")
        self.assertEqual(status, 200)
        tasks = json.loads(body)
        self.assertTrue(any(item["status"] == "completed" for item in tasks))

        status, _content_type, body = self.request(
            "GET",
            f"/api/plan?program_id={self.program_id}",
        )
        self.assertEqual(status, 200)
        plan = json.loads(body)
        self.assertFalse(plan["network_enabled"])

        status, _content_type, body = self.request(
            "GET",
            f"/api/report?program_id={self.program_id}",
        )
        self.assertEqual(status, 200)
        self.assertIn("markdown", json.loads(body))

        self.db.add_finding(
            self.program_id, "Web bridge finding", "desc", "verified", "medium"
        )
        status, _content_type, body = self.request(
            "GET",
            f"/api/findings?program_id={self.program_id}",
        )
        self.assertEqual(status, 200)
        findings = json.loads(body)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Web bridge finding")

        status, _content_type, body = self.request(
            "GET",
            f"/api/imports?program_id={self.program_id}",
        )
        self.assertEqual(status, 200)
        imports_payload = json.loads(body)
        self.assertIn("scan_imports", imports_payload)
        self.assertIn("analysis_artifacts", imports_payload)


    def test_synced_targets_are_revalidated_and_saved_without_scan_authorization(self):
        repository = IntegrationRepository(self.db)
        imported = ImportedProgram(
            integration_id="hackerone",
            external_program_id="fixture-1",
            source_record_id="sync-fixture-1",
            handle="fixture",
            name="Fixture bounty",
            program_url="https://fixture.test/program",
            policy="Fixture policy",
            in_scope_assets=[
                "api.fixture.test",
                {"asset_identifier": "app.fixture.test", "asset_type": "web"},
            ],
            out_of_scope_assets=["admin.fixture.test"],
            last_synced_at=utc_now(),
            data_provenance={"source_url": "https://fixture.test/program"},
            access_status="available",
            scope_status="available",
        )
        stored = repository.store_program(imported)
        local_program_id = stored["local_program_id"]
        status, _content_type, body = self.request("GET", "/api/targets")
        self.assertEqual(status, 200)
        candidates = json.loads(body)["candidates"]
        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(item["selectable"] for item in candidates))
        self.assertTrue(
            all(item["scope_verification_status"] == "verified" for item in candidates)
        )
        self.assertTrue(
            all(item["scan_authorization_status"] == "not_granted" for item in candidates)
        )
        status, _content_type, body = self.request(
            "POST",
            "/api/targets/select",
            {"target_ids": [item["id"] for item in candidates]},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["added_count"], 2)
        self.assertEqual(result["scan_authorization_status"], "not_granted")
        saved = [
            item
            for item in self.db.assets()
            if item["program_id"] == local_program_id
        ]
        self.assertEqual(
            {item["value"] for item in saved},
            {"api.fixture.test", "app.fixture.test"},
        )
        self.assertTrue(
            all(
                json.loads(item["notes"])["scan_authorization_status"]
                == "not_granted"
                for item in saved
            )
        )

        updated = ImportedProgram(
            integration_id="hackerone",
            external_program_id="fixture-1",
            source_record_id="sync-fixture-2",
            handle="fixture",
            name="Fixture bounty",
            program_url="https://fixture.test/program",
            policy="Fixture policy",
            in_scope_assets=["api.fixture.test"],
            out_of_scope_assets=["admin.fixture.test", "app.fixture.test"],
            scope_exclusions=["api.fixture.test"],
            last_synced_at=utc_now(),
            data_provenance={"source_url": "https://fixture.test/program"},
            access_status="available",
            scope_status="available",
        )
        repository.store_program(updated)
        status, _content_type, _body = self.request(
            "POST",
            "/api/targets/select",
            {"target_ids": [candidates[1]["id"]]},
        )
        self.assertEqual(status, 400)
        status, _content_type, _body = self.request(
            "POST",
            "/api/targets/select",
            {"target_ids": [candidates[0]["id"]]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            len(
                [
                    item
                    for item in self.db.assets()
                    if item["program_id"] == local_program_id
                ]
            ),
            2,
        )

    def test_stale_synced_scope_cannot_be_selected(self):
        repository = IntegrationRepository(self.db)
        imported = ImportedProgram(
            integration_id="hackerone",
            external_program_id="stale-fixture",
            source_record_id="stale-sync-fixture",
            handle="stale-fixture",
            name="Stale fixture",
            program_url="https://fixture.test/program",
            policy="Fixture policy",
            in_scope_assets=[
                {"asset_identifier": "api.fixture.test", "asset_type": "rest_api"}
            ],
            last_synced_at=(
                datetime.now(UTC) - timedelta(hours=24, seconds=1)
            ).isoformat(),
            data_provenance={"source_url": "https://fixture.test/program"},
            access_status="available",
            scope_status="available",
        )
        repository.store_program(imported)

        status, _content_type, body = self.request("GET", "/api/targets")
        self.assertEqual(status, 200)
        candidate = json.loads(body)["candidates"][0]
        self.assertEqual(candidate["scope_verification_status"], "stale")
        self.assertEqual(candidate["review_recommendation"]["status"], "stale")
        self.assertFalse(candidate["selectable"])

        status, _content_type, _body = self.request(
            "POST",
            "/api/targets/select",
            {"target_ids": [candidate["id"]]},
        )
        self.assertEqual(status, 400)

    def create_approved_local_plan(self, tool="draft_local_report"):
        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans",
            {
                "program_id": self.program_id,
                "tool": tool,
                "description": "Local fixture review",
            },
        )
        self.assertEqual(status, 201, body.decode("utf-8"))
        plan = json.loads(body)
        self.assertFalse(plan["network_enabled"])
        self.assertIsNone(plan["decision"])
        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans/decision",
            {"plan_id": plan["plan_id"], "decision": "approved"},
        )
        self.assertEqual(status, 200, body.decode("utf-8"))
        self.assertTrue(json.loads(body)["approved"])
        return plan["plan_id"]

    def force_schedule_due(self, schedule_id):
        self.bridge.task_scheduler.stop()
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE task_schedules SET next_run_at=? WHERE id=?",
                ("2000-01-01T00:00:00+00:00", schedule_id),
            )

    def test_local_task_plan_requires_approval_and_exposes_schedule_controls(self):
        status, _content_type, body = self.request("GET", "/api/task-tools")
        self.assertEqual(status, 200)
        tools = json.loads(body)
        self.assertEqual(
            {item["tool"] for item in tools},
            {
                "analyze_saved_policy",
                "analyze_policy_contradictions",
                "draft_finding_chains",
                "draft_local_report",
            },
        )
        self.assertTrue(all(item["network_enabled"] is False for item in tools))

        status, _content_type, _body = self.request(
            "POST",
            "/api/task-plans",
            {"program_id": self.program_id, "tool": "check_security_headers"},
        )
        self.assertEqual(status, 403)

        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans",
            {
                "program_id": self.program_id,
                "tool": "draft_local_report",
                "description": "Awaiting explicit review",
            },
        )
        self.assertEqual(status, 201)
        unapproved_plan = json.loads(body)
        self.assertEqual(
            unapproved_plan["scope_reference"],
            "local SQLite program {}".format(self.program_id),
        )
        self.assertEqual(unapproved_plan["scope_assets"], ["in.example.test"])
        self.assertEqual(unapproved_plan["steps"][0]["expected_requests"], 0)
        self.assertFalse(unapproved_plan["steps"][0]["sends_data_externally"])
        status, _content_type, _body = self.request(
            "POST",
            "/api/task-plans/schedule",
            {"plan_id": unapproved_plan["plan_id"], "interval_seconds": 60},
        )
        self.assertEqual(status, 403)

        plan_id = self.create_approved_local_plan()
        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans/execute",
            {"plan_id": plan_id},
        )
        self.assertEqual(status, 200, body.decode("utf-8"))
        execution = json.loads(body)
        self.assertEqual(execution["status"], "completed")
        self.assertFalse(execution["network_enabled"])

        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans/schedule",
            {"plan_id": plan_id, "interval_seconds": 60},
        )
        self.assertEqual(status, 201, body.decode("utf-8"))
        schedule = json.loads(body)
        self.assertFalse(schedule["network_enabled"])
        self.assertEqual(schedule["status"], "active")

        status, _content_type, body = self.request(
            "GET", f"/api/schedules?program_id={self.program_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)[0]["id"], schedule["id"])

        for action, expected in (("pause", "paused"), ("resume", "active")):
            status, _content_type, body = self.request(
                "POST", f"/api/schedules/{schedule['id']}/{action}", {}
            )
            self.assertEqual(status, 200, body.decode("utf-8"))
            self.assertEqual(json.loads(body)["status"], expected)

        status, _content_type, body = self.request(
            "POST", "/api/scheduler/emergency-stop", {}
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["emergency_stopped"])
        self.assertEqual(self.bridge.task_scheduler.get(schedule["id"])["status"], "paused")

        status, _content_type, _body = self.request(
            "POST", f"/api/schedules/{schedule['id']}/resume", {}
        )
        self.assertEqual(status, 409)
        status, _content_type, body = self.request(
            "POST", "/api/scheduler/reset-emergency-stop", {}
        )
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["emergency_stopped"])
        self.assertEqual(self.bridge.task_scheduler.get(schedule["id"])["status"], "paused")

    def test_scheduler_rechecks_policy_before_running_approved_plan(self):
        from core.policy_engine import PolicyEngine

        plan_id = self.create_approved_local_plan()
        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans/schedule",
            {"plan_id": plan_id, "interval_seconds": 60},
        )
        self.assertEqual(status, 201, body.decode("utf-8"))
        schedule_id = json.loads(body)["id"]

        PolicyEngine(self.db).update(
            {"tool_overrides": {"draft_local_report": "forbidden"}},
            actor="local-test",
            reason="policy drift fixture",
        )
        self.force_schedule_due(schedule_id)
        before = len(self.db.runs(limit=100))
        result = self.bridge.task_scheduler.run_due_once()

        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(self.bridge.task_scheduler.get(schedule_id)["status"], "paused")
        self.assertEqual(len(self.db.runs(limit=100)), before)

    def test_scheduler_rechecks_exact_scope_before_running_approved_plan(self):
        plan_id = self.create_approved_local_plan()
        status, _content_type, body = self.request(
            "POST",
            "/api/task-plans/schedule",
            {"plan_id": plan_id, "interval_seconds": 60},
        )
        self.assertEqual(status, 201, body.decode("utf-8"))
        schedule_id = json.loads(body)["id"]
        self.db.add_asset(
            self.program_id,
            "domain",
            "newly-added.example.test",
            "in_scope",
        )

        self.force_schedule_due(schedule_id)
        result = self.bridge.task_scheduler.run_due_once()

        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(self.bridge.task_scheduler.get(schedule_id)["status"], "paused")
        self.assertFalse(self.bridge.task_scheduler.status()["network_enabled"])

if __name__ == "__main__":
    unittest.main()
