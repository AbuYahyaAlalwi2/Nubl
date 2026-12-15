import tempfile
import unittest
from pathlib import Path

from core.local_auth import LocalAuthStore
from storage import Database


class LocalAuthStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temporary.name) / "nubl.sqlite3")
        self.auth = LocalAuthStore(self.db)

    def tearDown(self):
        self.temporary.cleanup()

    def test_register_login_restore_and_revoke_are_local(self):
        self.assertTrue(self.auth.setup_required())
        created = self.auth.create_owner(
            "Local owner", "Owner@Example.test", "long-local-passphrase"
        )
        self.assertFalse(self.auth.setup_required())
        self.assertEqual(
            self.auth.restore(created["token"]),
            {"name": "Local owner", "email": "owner@example.test"},
        )

        logged_in = self.auth.login("OWNER@example.test", "long-local-passphrase")
        self.assertEqual(logged_in["user"]["email"], "owner@example.test")
        self.assertIsNotNone(self.auth.restore(logged_in["token"]))
        self.assertTrue(self.auth.logout(logged_in["token"]))
        self.assertIsNone(self.auth.restore(logged_in["token"]))

        with self.db.connect() as connection:
            account = connection.execute(
                "SELECT email, password_salt, password_hash FROM nubl_local_account"
            ).fetchone()
            self.assertEqual(account["email"], "owner@example.test")
            self.assertNotEqual(account["password_hash"], "long-local-passphrase")
            self.assertEqual(len(account["password_salt"]), 32)
            self.assertTrue(
                all("local_session" in row["action"] or "local_account" in row["action"]
                    for row in connection.execute("SELECT action FROM audit_log"))
            )

    def test_bad_password_duplicate_setup_and_short_password_are_rejected(self):
        self.auth.create_owner("Owner", "owner@example.test", "long-local-passphrase")
        with self.assertRaises(PermissionError):
            self.auth.login("owner@example.test", "incorrect-local-passphrase")
        with self.assertRaises(PermissionError):
            self.auth.create_owner("Other", "other@example.test", "another-long-passphrase")

        new_db = Database(Path(self.temporary.name) / "other.sqlite3")
        with self.assertRaises(ValueError):
            LocalAuthStore(new_db).create_owner("Owner", "owner@example.test", "short")

    def test_local_desktop_session_does_not_require_a_password(self):
        self.auth.create_owner(
            "Local owner",
            "owner@example.test",
            "long-local-passphrase",
        )

        session = self.auth.create_local_session()

        self.assertEqual(
            self.auth.restore(session["token"]),
            {"name": "Local owner", "email": "owner@example.test"},
        )


if __name__ == "__main__":
    unittest.main()
