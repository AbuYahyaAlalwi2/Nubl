import http.client
import json
import tempfile
import unittest
from pathlib import Path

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

    def test_local_desktop_session_can_be_created_without_password(self):
        self.bridge.auth.create_owner(
            "Local owner",
            "owner@example.test",
            "long-local-passphrase",
        )

        status, _content_type, body = self.request(
            "POST",
            "/api/auth/local-session",
            {},
        )

        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["user"]["email"], "owner@example.test")
        self.assertIsNotNone(
            self.bridge.auth.restore(result["token"]),
        )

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


if __name__ == "__main__":
    unittest.main()
