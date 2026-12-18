"""اختبارات محرّك السياسات المركزي (م7)."""

import json
import tempfile
import unittest
from pathlib import Path

from core.policy_engine import (
    POLICY_KEY,
    PolicyEngine,
    PolicyError,
    default_policy,
)
from storage import Database


class PolicyEngineBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.engine = PolicyEngine(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def request(
        self,
        tool,
        risk="low",
        impact="read_only",
        external=False,
        technique_class="local_review",
        expected_requests=0,
    ):
        return {
            "tool": tool,
            "risk": risk,
            "impact": impact,
            "sends_data_externally": external,
            "technique_class": technique_class,
            "expected_requests": expected_requests,
        }


class DefaultPolicyTests(PolicyEngineBase):
    def test_default_mode_is_semi_auto(self):
        policy = self.engine.load()
        self.assertEqual(policy["automation_mode"], "semi_auto")
        self.assertEqual(policy, default_policy())

    def test_read_only_allowed_operation_is_auto(self):
        decision = self.engine.evaluate(self.request("list_saved_assets"))
        self.assertTrue(decision["auto"])
        self.assertFalse(decision["requires_approval"])
        self.assertFalse(decision["forbidden"])

    def test_state_changing_requires_independent_approval(self):
        decision = self.engine.evaluate(
            self.request("reversible_marker", impact="state_changing")
        )
        self.assertFalse(decision["auto"])
        self.assertTrue(decision["requires_approval"])

    def test_external_data_send_requires_approval(self):
        decision = self.engine.evaluate(
            self.request("openclaw_external_action", external=True)
        )
        self.assertTrue(decision["requires_approval"])

    def test_pre_delegated_upload_is_auto_but_scoped(self):
        decision = self.engine.evaluate(
            self.request("hf_publish_dataset", impact="state_changing", external=True)
        )
        self.assertTrue(decision["auto"])
        self.assertFalse(decision["requires_approval"])

    def test_forbidden_operation_is_blocked(self):
        decision = self.engine.evaluate(self.request("delete_data"))
        self.assertTrue(decision["forbidden"])

    def test_high_risk_requires_approval_by_default(self):
        decision = self.engine.evaluate(self.request("check_tls", risk="high"))
        self.assertTrue(decision["requires_approval"])

    def test_critical_risk_always_requires_approval(self):
        decision = self.engine.evaluate(self.request("check_tls", risk="critical"))
        self.assertTrue(decision["requires_approval"])


class AutomationModeTests(PolicyEngineBase):
    def test_manual_mode_requires_approval_for_all(self):
        self.engine.update({"automation_mode": "manual"})
        decision = self.engine.evaluate(self.request("list_saved_assets"))
        self.assertFalse(decision["auto"])
        self.assertTrue(decision["requires_approval"])

    def test_auto_mode_still_requires_sensitive_approval(self):
        self.engine.update({"automation_mode": "auto_within_delegation"})
        self.assertTrue(
            self.engine.evaluate(self.request("list_saved_assets"))["auto"]
        )
        self.assertTrue(
            self.engine.evaluate(
                self.request("reversible_marker", impact="state_changing")
            )["requires_approval"]
        )

    def test_auto_mode_requires_approval_for_network_or_active_operations(self):
        self.engine.update({"automation_mode": "auto_within_delegation"})
        network = self.engine.evaluate(
            self.request(
                "passive_lookup",
                technique_class="passive",
                expected_requests=1,
            )
        )
        active = self.engine.evaluate(
            self.request("active_probe", technique_class="active-safe")
        )
        self.assertTrue(network["requires_approval"])
        self.assertTrue(active["requires_approval"])

    def test_auto_mode_rejects_invalid_request_counts(self):
        self.engine.update({"automation_mode": "auto_within_delegation"})
        for expected_requests in (True, "0", 0.0):
            with self.subTest(expected_requests=expected_requests):
                decision = self.engine.evaluate(
                    self.request(
                        "list_saved_assets",
                        expected_requests=expected_requests,
                    )
                )
                self.assertFalse(decision["auto"])
                self.assertTrue(decision["requires_approval"])

    def test_manual_mode_cannot_be_overridden_by_auto_tool_setting(self):
        self.engine.update(
            {
                "automation_mode": "manual",
                "tool_overrides": {"list_saved_assets": "auto"},
            }
        )
        decision = self.engine.evaluate(self.request("list_saved_assets"))
        self.assertFalse(decision["auto"])
        self.assertTrue(decision["requires_approval"])


class OverrideTests(PolicyEngineBase):
    def test_tool_override_forces_approval(self):
        self.engine.update({"tool_overrides": {"list_saved_assets": "approval"}})
        self.assertTrue(
            self.engine.evaluate(self.request("list_saved_assets"))[
                "requires_approval"
            ]
        )

    def test_tool_override_forbids(self):
        self.engine.update({"tool_overrides": {"list_saved_assets": "forbidden"}})
        self.assertTrue(
            self.engine.evaluate(self.request("list_saved_assets"))["forbidden"]
        )

    def test_tool_override_cannot_bypass_sensitive_invariant(self):
        self.engine.update({"tool_overrides": {"reversible_marker": "auto"}})
        decision = self.engine.evaluate(
            self.request("reversible_marker", impact="state_changing")
        )
        self.assertTrue(decision["requires_approval"])

    def test_tool_overrides_are_replaced_not_merged(self):
        self.engine.update({"tool_overrides": {"list_saved_assets": "approval"}})
        self.engine.update({"tool_overrides": {}})
        policy = self.engine.load()
        self.assertEqual(policy["tool_overrides"], {})
        self.assertTrue(self.engine.evaluate(self.request("list_saved_assets"))["auto"])


class PersistenceAndAuditTests(PolicyEngineBase):
    def test_update_persists_and_reloads(self):
        self.engine.update({"automation_mode": "manual"}, actor="tester")
        reloaded = PolicyEngine(self.db).load()
        self.assertEqual(reloaded["automation_mode"], "manual")
        stored = json.loads(self.db.get_setting(POLICY_KEY))
        self.assertEqual(stored["automation_mode"], "manual")

    def test_update_is_audited(self):
        self.engine.update({"automation_mode": "manual"}, actor="tester", reason="اختبار")
        history = self.engine.history()
        self.assertTrue(history)
        self.assertEqual(history[0]["action"], "policy_update")

    def test_reset_restores_defaults(self):
        self.engine.update({"automation_mode": "manual"})
        self.engine.reset()
        self.assertEqual(self.engine.load(), default_policy())

    def test_deep_merge_preserves_other_sections(self):
        self.engine.update({"limits": {"max_retries": 5}})
        policy = self.engine.load()
        self.assertEqual(policy["limits"]["max_retries"], 5)
        self.assertEqual(policy["limits"]["max_requests_per_task"], 200)


class ValidationTests(PolicyEngineBase):
    def test_invalid_mode_rejected(self):
        with self.assertRaises(PolicyError):
            self.engine.update({"automation_mode": "wild"})

    def test_negative_limit_rejected(self):
        with self.assertRaises(PolicyError):
            self.engine.update({"limits": {"max_requests_per_task": 0}})

    def test_invalid_override_value_rejected(self):
        with self.assertRaises(PolicyError):
            self.engine.update({"tool_overrides": {"x": "maybe"}})

    def test_cannot_disable_critical_risk_approval(self):
        with self.assertRaises(PolicyError):
            self.engine.update({"require_approval": {"critical_risk": False}})

    def test_unknown_approval_key_rejected(self):
        with self.assertRaises(PolicyError):
            self.engine.update({"require_approval": {"made_up": True}})


class PolicyPageTests(unittest.TestCase):
    """اختبار صفحة إعدادات الموافقات المكتبية (م8)."""

    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        from workspace import PolicyPage

        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.page = PolicyPage(self.db)
        self.engine = PolicyEngine(self.db)

    def tearDown(self):
        self.page.deleteLater()
        self.temp.cleanup()

    def test_page_reflects_default_policy(self):
        self.assertEqual(self.page.mode.currentData(), "semi_auto")
        self.assertTrue(self.page.risk_checks["high"].isChecked())
        self.assertTrue(self.page.risk_checks["critical"].isChecked())
        self.assertFalse(self.page.risk_checks["critical"].isEnabled())
        self.assertEqual(self.page.max_requests.value(), 200)

    def test_save_persists_policy_and_audits(self):
        from unittest.mock import patch

        self.page.mode.setCurrentIndex(self.page.mode.findData("manual"))
        self.page.risk_checks["high"].setChecked(False)
        self.page.max_retries.setValue(7)
        self.page.overrides.setPlainText("list_saved_assets=approval")
        with patch("workspace.QMessageBox.information"):
            self.page.save()
        policy = self.engine.load()
        self.assertEqual(policy["automation_mode"], "manual")
        self.assertFalse(policy["require_approval"]["high_risk"])
        self.assertEqual(policy["limits"]["max_retries"], 7)
        self.assertEqual(policy["tool_overrides"], {"list_saved_assets": "approval"})
        self.assertTrue(self.engine.history())

    def test_reset_restores_defaults(self):
        from unittest.mock import patch

        self.engine.update({"automation_mode": "manual"})
        self.page.refresh()
        with patch("workspace.QMessageBox.information"):
            self.page.reset()
        self.assertEqual(self.engine.load(), default_policy())
        self.assertEqual(self.page.mode.currentData(), "semi_auto")


if __name__ == "__main__":
    unittest.main()
