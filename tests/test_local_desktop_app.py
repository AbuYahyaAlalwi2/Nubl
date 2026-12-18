import http.client
import json
import tempfile
import unittest
from pathlib import Path

from core.local_api_bridge import LocalApiBridge
from storage import Database


class LocalDesktopAppBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.ui = self.root / "ui"
        (self.ui / "assets").mkdir(parents=True)
        (self.ui / "index.html").write_text(
            "<!doctype html><html><head></head><body>local ui</body></html>",
            encoding="utf-8",
        )
        (self.ui / "assets" / "app.js").write_text("window.ready=true;", encoding="utf-8")
        self.db = Database(self.root / "nubl.sqlite3")
        self.bridge = LocalApiBridge(self.db, open_asm_ui_root=self.ui)
        self.connection = http.client.HTTPConnection(
            "127.0.0.1", self.bridge.port, timeout=5
        )

    def tearDown(self):
        self.connection.close()
        self.bridge.stop()
        self.temporary.cleanup()

    def request(self, method, path, body=None):
        headers = {"Host": f"127.0.0.1:{self.bridge.port}"}
        if path.startswith("/api/"):
            headers["Authorization"] = "Bearer " + self.bridge.browser_token
            headers["Origin"] = self.bridge.url.rstrip("/")
        encoded = None
        if body is not None:
            encoded = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded))
        self.connection.request(method, path, body=encoded, headers=headers)
        response = self.connection.getresponse()
        result = response.read()
        return response.status, response.getheader("Content-Type"), result

    def test_bundled_ui_is_served_on_loopback_and_receives_local_bridge_config(self):
        status, content_type, page = self.request("GET", "/login")
        self.assertEqual(status, 200)
        self.assertIn("text/html", content_type)
        self.assertIn(b"__NUBL_LOCAL_API__", page)
        self.assertIn(self.bridge.browser_token.encode(), page)

        status, content_type, asset = self.request("GET", "/assets/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", content_type)
        self.assertEqual(asset, b"window.ready=true;")

    def test_openasm_static_ui_receives_local_bridge_without_injected_cards(self):
        openasm = self.root / "openasm"
        openasm.mkdir()
        nubl_ui = self.root / "nubl-ui"
        nubl_ui.mkdir()
        (nubl_ui / "openasm-nubl.js").write_text(
            "window.__NUBL_OPENASM_CARDS_LOADED__ = true;",
            encoding="utf-8",
        )
        (openasm / "index.html").write_text(
            "<!doctype html><html><head></head><body><main id='root'></main></body></html>",
            encoding="utf-8",
        )
        self.bridge.open_asm_ui_root = openasm
        self.bridge.nubl_ui_root = nubl_ui
        status, content_type, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", content_type)
        self.assertIn(b"__NUBL_LOCAL_API__", page)
        self.assertNotIn(b"nubl-openasm-integrations", page)
        self.assertNotIn(b"data-scope-action", page)
        self.assertNotIn(b"nubl-embedded-panel", page)
        self.assertNotIn(b"nubl-menu-group", page)
        self.assertNotIn(b"<iframe", page)

        status, content_type, script = self.request("GET", "/nubl/openasm-nubl.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", content_type)
        self.assertIn(b"__NUBL_OPENASM_CARDS_LOADED__", script)

    def test_local_owner_setup_login_restore_and_logout_use_only_local_api(self):
        status, _content_type, data = self.request("GET", "/api/auth/status")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)["setup_required"])

        status, _content_type, data = self.request(
            "POST",
            "/api/auth/setup",
            {
                "name": "Nubl owner",
                "email": "owner@example.test",
                "password": "local-only-passphrase",
            },
        )
        self.assertEqual(status, 201)
        initial = json.loads(data)
        self.assertEqual(initial["user"]["email"], "owner@example.test")

        status, _content_type, data = self.request(
            "POST", "/api/auth/session", {"token": initial["token"]}
        )
        self.assertEqual(json.loads(data)["user"]["name"], "Nubl owner")

        status, _content_type, data = self.request(
            "POST",
            "/api/auth/login",
            {"email": "owner@example.test", "password": "local-only-passphrase"},
        )
        self.assertEqual(status, 200)
        logged_in = json.loads(data)

        status, _content_type, data = self.request(
            "POST", "/api/auth/logout", {"token": logged_in["token"]}
        )
        self.assertTrue(json.loads(data)["revoked"])

        status, _content_type, data = self.request(
            "POST", "/api/auth/session", {"token": logged_in["token"]}
        )
        self.assertIsNone(json.loads(data)["user"])

        with self.db.connect() as connection:
            self.assertEqual(
                connection.execute("SELECT count(*) FROM nubl_local_account").fetchone()[0],
                1,
            )


if __name__ == "__main__":
    unittest.main()
