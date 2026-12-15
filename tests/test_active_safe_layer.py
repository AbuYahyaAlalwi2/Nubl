import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from core.cost_guard import (
    DailyCostLimitExceeded,
    enforce_daily_limit,
    estimate_cost,
    normalize_usage,
)
from core.nlp_orchestrator import NLPOrchestrator
from core.runner.active_checks import (
    ActiveSafeRunner,
    perform_dns_records,
    perform_security_headers,
    quarantine_active_result,
)
from core.runner.capability import TechniqueClass
from core.runner.capability_store import (
    CapabilityStore,
    policy_snapshot_hash,
    revoke_local_grants,
)
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolRegistry

SIGNING_KEY = b"n" * 32


def _fake_check(asset):
    return {
        "check": "check_dns_records",
        "asset": asset,
        "technique_class": "active-safe",
        "requests_made": 0,
        "network_requests_made": 0,
        "observations": {"resolved": True},
        "findings": [
            {
                "title": "ملاحظة فحص آمن",
                "description": "وصف",
                "category": "dns_records",
                "location": asset,
                "severity": "low",
                "confidence": "medium",
                "confidence_score": 0.5,
                "reason": "اختبار",
                "fingerprint": "a" * 64,
            }
        ],
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


class CostGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_normalize_usage_across_providers(self):
        self.assertEqual(
            normalize_usage("OpenAI", {"prompt_tokens": 10, "completion_tokens": 5}),
            {"input_tokens": 10, "output_tokens": 5},
        )
        self.assertEqual(
            normalize_usage("Claude", {"input_tokens": 7, "output_tokens": 3}),
            {"input_tokens": 7, "output_tokens": 3},
        )
        self.assertEqual(
            normalize_usage(
                "Gemini",
                {"promptTokenCount": 4, "candidatesTokenCount": 2},
            ),
            {"input_tokens": 4, "output_tokens": 2},
        )
        self.assertEqual(
            normalize_usage("Ollama", {"prompt_eval_count": 6, "eval_count": 1}),
            {"input_tokens": 6, "output_tokens": 1},
        )
        self.assertEqual(
            normalize_usage("OpenAI", None),
            {"input_tokens": 0, "output_tokens": 0},
        )
        self.assertEqual(
            normalize_usage("OpenAI", {"prompt_tokens": True, "completion_tokens": -4}),
            {"input_tokens": 0, "output_tokens": 0},
        )

    def test_estimate_cost_uses_provider_pricing(self):
        usage = {"input_tokens": 1_000_000, "output_tokens": 1_000_000}
        self.assertEqual(estimate_cost("Claude", usage), 18.0)
        self.assertEqual(estimate_cost("Ollama", usage), 0.0)
        self.assertEqual(estimate_cost("OpenAI", None), 0.0)

    def test_enforce_daily_limit_blocks_and_allows(self):
        self.assertEqual(enforce_daily_limit(self.db, "Claude", 0.0), 0.0)
        self.db.record_model_interaction(
            None,
            "Claude",
            "model",
            {"messages": []},
            {"text": "ok"},
            cost_estimate=5.0,
        )
        with self.assertRaises(DailyCostLimitExceeded):
            enforce_daily_limit(self.db, "Claude", 1.0)
        self.assertEqual(enforce_daily_limit(self.db, "Claude", 100.0), 5.0)
        self.assertEqual(self.db.daily_model_cost(provider="Claude"), 5.0)
        self.assertEqual(self.db.daily_model_cost(provider="OpenAI"), 0.0)

    def test_record_model_interaction_rejects_invalid_cost(self):
        with self.assertRaises(ValueError):
            self.db.record_model_interaction(
                None,
                "Claude",
                "model",
                {},
                {},
                cost_estimate=-1.0,
            )


class CapabilityStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Test Program")
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)

    def tearDown(self):
        self.temp.cleanup()

    def _issue(self, ttl_minutes=60, now=None, asset="example.com"):
        return self.store.issue(
            program_id=self.program_id,
            asset=asset,
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
            ttl_minutes=ttl_minutes,
            now=now,
        )

    def test_policy_snapshot_hash_is_sha256(self):
        value = policy_snapshot_hash(self.db, self.program_id)
        self.assertTrue(value.startswith("sha256:"))
        self.assertEqual(len(value), len("sha256:") + 64)

    def test_issue_and_lookup_valid_grant(self):
        capability = self._issue()
        self.assertEqual(capability.technique_class, TechniqueClass.ACTIVE_SAFE)
        found = self.store.grant_for_asset(self.program_id, "example.com")
        self.assertIsNotNone(found)
        self.assertEqual(found.id, capability.id)
        self.assertEqual(found.signature, capability.signature)
        self.assertIsNone(
            self.store.grant_for_asset(self.program_id, "other.example.com")
        )

    def test_expired_grant_is_ignored(self):
        past = datetime.now(timezone.utc) - timedelta(hours=2)
        self._issue(ttl_minutes=60, now=past)
        self.assertIsNone(self.store.grant_for_asset(self.program_id, "example.com"))

    def test_revoke_clears_grants(self):
        self._issue()
        self.assertTrue(revoke_local_grants(self.db))
        self.assertIsNone(self.store.grant_for_asset(self.program_id, "example.com"))
        self.assertEqual(self.db.capability_grants(self.program_id), [])

    def test_wildcard_asset_is_rejected(self):
        with self.assertRaises(ValueError):
            self._issue(asset="*.example.com")


class ActiveSafeRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Test Program")
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)
        self.runner = ActiveSafeRunner(self.db, self.store)

    def tearDown(self):
        self.temp.cleanup()

    def _capability(self):
        return self.store.issue(
            program_id=self.program_id,
            asset="example.com",
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
        )

    def test_run_executes_registered_check_after_authorization(self):
        capability = self._capability()
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_dns_records": _fake_check},
        ):
            result = self.runner.run(capability, "check_dns_records")
        self.assertEqual(result["asset"], "example.com")
        self.assertEqual(result["capability_id"], capability.id)
        self.assertEqual(result["technique_class"], "active-safe")

    def test_dns_check_does_not_consume_target_rate_limit(self):
        capability = self._capability()
        limiter = MagicMock()
        runner = ActiveSafeRunner(self.db, self.store, rate_limiter=limiter)
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_dns_records": _fake_check},
        ):
            runner.run(capability, "check_dns_records")
        limiter.consume.assert_not_called()

    def test_network_check_consumes_target_rate_limit(self):
        capability = self._capability()
        limiter = MagicMock()
        runner = ActiveSafeRunner(self.db, self.store, rate_limiter=limiter)
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_tls_config": _fake_check},
        ):
            runner.run(capability, "check_tls_config")
        limiter.consume.assert_called_once()

    def test_run_rejects_unknown_check(self):
        capability = self._capability()
        with self.assertRaises(PermissionError):
            self.runner.run(capability, "not_a_check")

    def test_run_rejects_wrong_technique_class(self):
        capability = self._capability()
        tampered = type(capability)(
            **{**capability.as_dict(), "technique_class": TechniqueClass.PASSIVE}
        )
        with self.assertRaises(PermissionError):
            self.runner.run(tampered, "check_dns_records")

    def test_quarantine_active_result_creates_pending_findings(self):
        result = _fake_check("example.com")
        ids = quarantine_active_result(self.db, self.program_id, result)
        self.assertEqual(len(ids), 1)
        pending = self.db.pending_findings(self.program_id)
        self.assertEqual(pending[0]["title"], "ملاحظة فحص آمن")
        self.assertEqual(pending[0]["status"], "pending")


class ActiveCheckImplementationTests(unittest.TestCase):
    """يغطي التنفيذ الحقيقي للفحوصات (بلا نسخة وهمية) لالتقاط أخطاء TLS/الفهرسة."""

    def test_security_headers_uses_tls_and_parses_response(self):
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Strict-Transport-Security: max-age=63072000\r\n"
            b"Content-Security-Policy: default-src 'self'\r\n"
            b"X-Content-Type-Options: nosniff\r\n"
            b"X-Frame-Options: DENY\r\n"
            b"Referrer-Policy: no-referrer\r\n"
            b"Permissions-Policy: geolocation=()\r\n"
            b"\r\n<html></html>"
        )
        fake_tls = MagicMock()
        fake_tls.recv = MagicMock(return_value=response)
        context = MagicMock()
        context.wrap_socket = MagicMock(return_value=fake_tls)
        with patch(
            "core.runner.active_checks._connect", return_value=MagicMock()
        ), patch(
            "core.runner.active_checks.ssl.create_default_context",
            return_value=context,
        ):
            result = perform_security_headers("example.com")
        _args, kwargs = context.wrap_socket.call_args
        self.assertEqual(kwargs.get("server_hostname"), "example.com")
        self.assertEqual(
            result["observations"]["status_line"], "HTTP/1.1 200 OK"
        )
        self.assertEqual(result["observations"]["missing_headers"], [])
        self.assertEqual(result["findings"], [])

    def test_security_headers_reports_handshake_failure(self):
        context = MagicMock()
        context.wrap_socket = MagicMock(side_effect=ssl.SSLError("boom"))
        with patch(
            "core.runner.active_checks._connect", return_value=MagicMock()
        ), patch(
            "core.runner.active_checks.ssl.create_default_context",
            return_value=context,
        ):
            result = perform_security_headers("example.com")
        self.assertFalse(result["observations"]["handshake_ok"])
        self.assertEqual(result["findings"], [])

    def test_dns_records_indexes_resolved_addresses_without_error(self):
        fake = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, ("93.184.216.34", 443))
        ]
        with patch("page_reader.resolve_public_addresses", return_value=fake):
            result = perform_dns_records("example.com")
        self.assertEqual(
            result["observations"]["addresses"], ["93.184.216.34"]
        )
        self.assertEqual(result["findings"], [])


class OrchestratorActiveSafeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Test Program")
        self.db.add_asset(
            self.program_id,
            "domain",
            "example.com",
            "in_scope",
        )
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)

    def tearDown(self):
        self.temp.cleanup()

    def _orchestrator(self, approved=True, active_runner=None):
        return Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda action, scope, reason: approved,
            active_runner=active_runner,
        )

    def test_requires_configured_runner(self):
        orchestrator = self._orchestrator()
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        with self.assertRaises(PermissionError):
            orchestrator.execute_active_safe(
                run_id,
                "check_dns_records",
                {"program_id": self.program_id, "asset": "example.com"},
                "example.com",
            )

    def test_full_flow_issues_pending_findings_and_audit(self):
        self.store.issue(
            program_id=self.program_id,
            asset="example.com",
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
        )
        orchestrator = self._orchestrator(active_runner=self.runner())
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_dns_records": _fake_check},
        ):
            result = orchestrator.execute_active_safe(
                run_id,
                "check_dns_records",
                {"program_id": self.program_id, "asset": "example.com"},
                "example.com",
            )
        self.assertEqual(result["asset"], "example.com")
        self.assertEqual(len(result["pending_finding_ids"]), 1)
        self.assertEqual(len(self.db.pending_findings(self.program_id)), 1)

    def test_requires_human_approval(self):
        self.store.issue(
            program_id=self.program_id,
            asset="example.com",
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
        )
        orchestrator = self._orchestrator(approved=False, active_runner=self.runner())
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_dns_records": _fake_check},
        ):
            with self.assertRaises(PermissionError):
                orchestrator.execute_active_safe(
                    run_id,
                    "check_dns_records",
                    {"program_id": self.program_id, "asset": "example.com"},
                    "example.com",
                )

    def test_missing_capability_is_rejected(self):
        orchestrator = self._orchestrator(active_runner=self.runner())
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_dns_records": _fake_check},
        ):
            with self.assertRaises(PermissionError):
                orchestrator.execute_active_safe(
                    run_id,
                    "check_dns_records",
                    {"program_id": self.program_id, "asset": "example.com"},
                    "example.com",
                )

    def runner(self):
        if not hasattr(self, "_runner"):
            self._runner = ActiveSafeRunner(self.db, self.store)
        return self._runner


class RegistryActiveSafeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_active_safe_tools_are_registered_with_own_permission(self):
        definitions = {
            definition.name: definition
            for definition in self.registry.definitions()
        }
        for name in (
            "check_security_headers",
            "check_tls_config",
            "check_dns_records",
        ):
            self.assertIn(name, definitions)
            self.assertEqual(definitions[name].permission_level, "active_safe")
            self.assertEqual(definitions[name].max_requests, 1)

    def test_direct_execution_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.registry.execute(
                "check_security_headers",
                {"program_id": 1, "asset": "example.com"},
            )

    def test_missing_asset_is_rejected_by_schema(self):
        with self.assertRaises(ValueError):
            self.registry.validate_input(
                "check_tls_config",
                {"program_id": 1},
            )


class NLPActiveSafeRoutingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("Test Program")
        self.db.add_asset(self.program_id, "domain", "example.com", "in_scope")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)
        self.nlp = NLPOrchestrator()

    def tearDown(self):
        self.temp.cleanup()

    def _orchestrator(self, approved=True):
        return Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda action, scope, reason: approved,
            active_runner=ActiveSafeRunner(self.db, self.store),
        )

    def _prepared(self):
        prepared, rejected = self.nlp.prepare_tool_calls(
            [
                {
                    "name": "check_dns_records",
                    "arguments": {
                        "program_id": self.program_id,
                        "asset": "example.com",
                    },
                }
            ],
            self.registry,
        )
        self.assertEqual(rejected, [])
        self.assertEqual(len(prepared), 1)
        return prepared

    def test_prepare_accepts_active_safe_tool(self):
        self.assertEqual(self._prepared()[0]["name"], "check_dns_records")

    def test_execute_approved_routes_to_active_safe(self):
        self.store.issue(
            program_id=self.program_id,
            asset="example.com",
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
        )
        orchestrator = self._orchestrator()
        run_id = orchestrator.plan(
            self.db.create_conversation(),
            "passive",
            "فحص نشط آمن",
        )
        with patch.dict(
            "core.runner.active_checks.ACTIVE_CHECKS",
            {"check_dns_records": _fake_check},
        ):
            results = self.nlp.execute_approved(
                run_id,
                self._prepared(),
                orchestrator,
                approved=True,
            )
        self.assertIn("result", results[0])
        self.assertEqual(len(results[0]["result"]["pending_finding_ids"]), 1)
        self.assertEqual(len(self.db.pending_findings(self.program_id)), 1)

    def test_execute_approved_requires_preissued_capability(self):
        orchestrator = self._orchestrator()
        run_id = orchestrator.plan(
            self.db.create_conversation(),
            "passive",
            "فحص نشط آمن",
        )
        results = self.nlp.execute_approved(
            run_id,
            self._prepared(),
            orchestrator,
            approved=True,
        )
        self.assertIn("error", results[0])
        self.assertEqual(self.db.pending_findings(self.program_id), [])


if __name__ == "__main__":
    unittest.main()
