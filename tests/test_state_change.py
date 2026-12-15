"""اختبارات طبقة Tier3/تغيير الحالة: manifest أثر، تراجع، موافقة مستقلة، وربط المنسّق."""

import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from core.nlp_orchestrator import NLPOrchestrator
from core.runner.capability import TechniqueClass
from core.runner.capability_store import CapabilityStore, policy_snapshot_hash
from core.runner.plan_approval import (
    ApprovalRefused,
    ImpactKind,
    PlanApprovalGate,
    PlanStep,
    RiskLevel,
    TaskPlan,
)
from core.runner.state_change import (
    STATE_OPERATIONS,
    StateChangeRefused,
    StateChangeRunner,
    StateOperation,
)
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolRegistry

SIGNING_KEY = b"s" * 32
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


class FakeTier3(StateOperation):
    def __init__(self):
        super().__init__(
            name="fake_tier3",
            description="فحص Tier3 اختباري للقراءة فقط.",
            technique_class=TechniqueClass.TIER3,
            impact="read_only",
            destructive=False,
            requires_rollback=False,
            expected_requests=1,
        )

    def preview(self, asset, arguments=None):
        return {
            "operation": self.name,
            "impact": self.impact,
            "destructive": False,
            "changes": [],
            "target": asset,
            "expected_requests": 1,
            "rollback": "",
        }

    def execute(self, asset, arguments=None):
        return {
            "check": self.name,
            "asset": asset,
            "technique_class": "tier3",
            "requests_made": 1,
            "network_requests_made": 1,
            "observations": {"methods": ["GET"]},
            "findings": [],
            "rollback": None,
            "created_at": NOW.isoformat(timespec="seconds"),
        }


class FakeStateChanging(StateOperation):
    def __init__(self):
        super().__init__(
            name="fake_state_change",
            description="عملية اختبارية مغيّرة للحالة قابلة للتراجع.",
            technique_class=TechniqueClass.STATE_CHANGING,
            impact="state_changing",
            destructive=False,
            requires_rollback=True,
            expected_requests=1,
        )

    def preview(self, asset, arguments=None):
        return {
            "operation": self.name,
            "impact": self.impact,
            "destructive": False,
            "changes": ["إنشاء مورد مؤقت"],
            "target": asset,
            "expected_requests": 1,
            "rollback": "حذف المورد المؤقت",
        }

    def execute(self, asset, arguments=None):
        return {
            "check": self.name,
            "asset": asset,
            "technique_class": "state-changing",
            "requests_made": 1,
            "network_requests_made": 1,
            "observations": {"created": True},
            "findings": [],
            "rollback": {"available": True, "method": "DELETE"},
            "created_at": NOW.isoformat(timespec="seconds"),
        }

    def rollback(self, asset, arguments=None, result=None):
        return {"rolled_back": True, "asset": asset}


class FakeDestructive(StateOperation):
    def __init__(self):
        super().__init__(
            name="fake_destructive",
            description="عملية مدمّرة اختبارية.",
            technique_class=TechniqueClass.STATE_CHANGING,
            impact="state_changing",
            destructive=True,
            requires_rollback=True,
            expected_requests=1,
        )

    def preview(self, asset, arguments=None):
        return {"operation": self.name, "destructive": True, "changes": ["حذف بيانات"]}

    def execute(self, asset, arguments=None):
        raise AssertionError("عملية مدمّرة يجب ألا تُنفّذ أبداً.")

    def rollback(self, asset, arguments=None, result=None):
        return {}


class FakeNoRollback(StateOperation):
    def __init__(self):
        super().__init__(
            name="fake_no_rollback",
            description="عملية مغيّرة للحالة بلا وسيلة تراجع.",
            technique_class=TechniqueClass.STATE_CHANGING,
            impact="state_changing",
            destructive=False,
            requires_rollback=True,
            expected_requests=1,
        )

    def preview(self, asset, arguments=None):
        return {"operation": self.name, "changes": ["تعديل إعداد"]}

    def execute(self, asset, arguments=None):
        raise AssertionError("عملية بلا تراجع يجب ألا تُنفّذ.")


class MarkerHandler(BaseHTTPRequestHandler):
    markers = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        type(self).markers[self.path] = body
        self._respond(b'{"ok":true}')

    def do_DELETE(self):
        type(self).markers.pop(self.path, None)
        self._respond(b'{"ok":true}')

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _respond(self, payload):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def _step(step_id, tool, *, technique_class, impact, rollback=""):
    return PlanStep(
        id=step_id,
        title="خطوة اختبار",
        tool=tool,
        technique_class=technique_class,
        risk=RiskLevel.MEDIUM,
        impact=impact,
        expected_requests=1,
        rollback=rollback,
        expected_outcome="نتيجة محجورة للمراجعة",
    )


class StateChangeRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Test Program")
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)
        self.gate = PlanApprovalGate(self.db)
        self.runner = StateChangeRunner(self.db, self.store, self.gate)

    def tearDown(self):
        self.temp.cleanup()

    def _plan(self, step, *, approved=True, asset="example.com"):
        plan = TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة طبقة Tier3",
            steps=(step,),
            scope_assets=(asset,),
        )
        submitted = self.gate.submit(plan)
        if approved:
            self.gate.decide(submitted, "approved")
        return submitted

    def _capability(self, technique, asset="example.com"):
        return self.store.issue(
            program_id=self.program_id,
            asset=asset,
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
            technique_class=technique,
            rate_limit="5 req/s",
        )

    def test_requires_plan(self):
        capability = self._capability(TechniqueClass.TIER3)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            with self.assertRaises(StateChangeRefused) as context:
                self.runner.run(None, "s1", capability)
        self.assertEqual(context.exception.reason, "plan_required")

    def test_refuses_destructive_operation(self):
        step = _step(
            "s1",
            "fake_destructive",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="إزالة",
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.STATE_CHANGING)
        with patch.dict(STATE_OPERATIONS, {"fake_destructive": FakeDestructive()}):
            with self.assertRaises(StateChangeRefused) as context:
                self.runner.run(
                    plan,
                    "s1",
                    capability,
                    human_approved=True,
                )
        self.assertEqual(context.exception.reason, "destructive_operation_refused")

    def test_requires_rollback_for_state_changing(self):
        step = _step(
            "s1",
            "fake_no_rollback",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="",
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.STATE_CHANGING)
        with patch.dict(STATE_OPERATIONS, {"fake_no_rollback": FakeNoRollback()}):
            with self.assertRaises(StateChangeRefused) as context:
                self.runner.run(plan, "s1", capability, human_approved=True)
        self.assertEqual(context.exception.reason, "rollback_required")

    def test_requires_independent_approval_for_state_change(self):
        step = _step(
            "s1",
            "fake_state_change",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="حذف المورد المؤقت",
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.STATE_CHANGING)
        with patch.dict(STATE_OPERATIONS, {"fake_state_change": FakeStateChanging()}):
            with self.assertRaises(StateChangeRefused) as context:
                self.runner.run(plan, "s1", capability, human_approved=False)
        self.assertEqual(context.exception.reason, "independent_approval_required")

    def test_rejects_wrong_technique_class(self):
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.STATE_CHANGING)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            with self.assertRaises(StateChangeRefused) as context:
                self.runner.run(plan, "s1", capability)
        self.assertEqual(context.exception.reason, "wrong_technique_class")

    def test_gate_blocks_unapproved_plan(self):
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step, approved=False)
        capability = self._capability(TechniqueClass.TIER3)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            with self.assertRaises(ApprovalRefused):
                self.runner.run(plan, "s1", capability)

    def test_tier3_runs_with_approved_plan_and_capability(self):
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.TIER3)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            result = self.runner.run(plan, "s1", capability)
        self.assertEqual(result["asset"], "example.com")
        self.assertEqual(result["technique_class"], "tier3")
        self.assertEqual(result["capability_id"], capability.id)

    def test_state_change_runs_with_independent_approval(self):
        step = _step(
            "s1",
            "fake_state_change",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="حذف المورد المؤقت",
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.STATE_CHANGING)
        with patch.dict(STATE_OPERATIONS, {"fake_state_change": FakeStateChanging()}):
            result = self.runner.run(plan, "s1", capability, human_approved=True)
            self.assertTrue(result["rollback"]["available"])
            outcome = self.runner.rollback(
                plan,
                "s1",
                capability,
                result=result,
            )
        self.assertTrue(outcome["rolled_back"])

    def test_rollback_unavailable_is_refused(self):
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step)
        capability = self._capability(TechniqueClass.TIER3)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            with self.assertRaises(StateChangeRefused) as context:
                self.runner.rollback(plan, "s1", capability)
        self.assertEqual(context.exception.reason, "rollback_unavailable")


class OrchestratorStateChangeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Test Program")
        self.db.add_asset(self.program_id, "domain", "example.com", "in_scope")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)
        self.gate = PlanApprovalGate(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _orchestrator(self, approved=True):
        return Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda action, scope, reason: approved,
            state_change_runner=StateChangeRunner(self.db, self.store, self.gate),
        )

    def _plan(self, step, *, approved=True, asset="example.com"):
        plan = TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة المنسّق",
            steps=(step,),
            scope_assets=(asset,),
        )
        submitted = self.gate.submit(plan)
        if approved:
            self.gate.decide(submitted, "approved")
        return submitted

    def _issue(self, technique, asset="example.com"):
        return self.store.issue(
            program_id=self.program_id,
            asset=asset,
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
            technique_class=technique,
            rate_limit="5 req/s",
        )

    def test_requires_configured_runner(self):
        orchestrator = Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda *args: True,
        )
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step)
        with self.assertRaises(PermissionError):
            orchestrator.execute_tier3(
                run_id,
                plan,
                "s1",
                {"program_id": self.program_id, "asset": "example.com"},
                "example.com",
            )

    def test_tier3_flow_records_audit_and_pending(self):
        self._issue(TechniqueClass.TIER3)
        orchestrator = self._orchestrator()
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            result = orchestrator.execute_tier3(
                run_id,
                plan,
                "s1",
                {"program_id": self.program_id, "asset": "example.com"},
                "example.com",
            )
        self.assertEqual(result["asset"], "example.com")
        self.assertEqual(result["pending_finding_ids"], [])
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("state_change_run", actions)

    def test_state_change_requires_independent_approval(self):
        self._issue(TechniqueClass.STATE_CHANGING)
        orchestrator = self._orchestrator(approved=False)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "تغيير")
        step = _step(
            "s1",
            "fake_state_change",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="حذف المورد المؤقت",
        )
        plan = self._plan(step)
        with patch.dict(STATE_OPERATIONS, {"fake_state_change": FakeStateChanging()}):
            with self.assertRaises(PermissionError):
                orchestrator.execute_state_change(
                    run_id,
                    plan,
                    "s1",
                    {"program_id": self.program_id, "asset": "example.com"},
                    "example.com",
                )
        run = self.db.runs()
        self.assertEqual(run[0]["status"], "cancelled")

    def test_state_change_refuses_out_of_scope_asset(self):
        self._issue(TechniqueClass.STATE_CHANGING, asset="evil.com")
        orchestrator = self._orchestrator()
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "تغيير")
        step = _step(
            "s1",
            "fake_state_change",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="حذف المورد المؤقت",
        )
        plan = self._plan(step, asset="evil.com")
        with patch.dict(STATE_OPERATIONS, {"fake_state_change": FakeStateChanging()}):
            with self.assertRaises(PermissionError):
                orchestrator.execute_state_change(
                    run_id,
                    plan,
                    "s1",
                    {"program_id": self.program_id, "asset": "evil.com"},
                    "evil.com",
                )

    def test_missing_capability_is_rejected(self):
        orchestrator = self._orchestrator()
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "فحص")
        step = _step(
            "s1",
            "fake_tier3",
            technique_class="tier3",
            impact=ImpactKind.READ_ONLY,
        )
        plan = self._plan(step)
        with patch.dict(STATE_OPERATIONS, {"fake_tier3": FakeTier3()}):
            with self.assertRaises(PermissionError):
                orchestrator.execute_tier3(
                    run_id,
                    plan,
                    "s1",
                    {"program_id": self.program_id, "asset": "example.com"},
                    "example.com",
                )


class LocalTargetStateChangeTests(unittest.TestCase):
    """تنفيذ حقيقي على خادم محلي فقط، مع إثبات إنشاء العلامة وحذفها (تراجع)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Local Lab")
        self.db.add_asset(self.program_id, "domain", "127.0.0.1", "in_scope")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)
        self.store = CapabilityStore(self.db, signing_key=SIGNING_KEY)
        self.gate = PlanApprovalGate(self.db)
        MarkerHandler.markers = {}
        self.server = HTTPServer(("127.0.0.1", 0), MarkerHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def test_real_state_change_and_rollback(self):
        self.store.issue(
            program_id=self.program_id,
            asset="127.0.0.1",
            policy_snapshot_hash=policy_snapshot_hash(self.db, self.program_id),
            technique_class=TechniqueClass.STATE_CHANGING,
            rate_limit="5 req/s",
        )
        orchestrator = Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda *args: True,
            state_change_runner=StateChangeRunner(self.db, self.store, self.gate),
        )
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "علامة")
        step = _step(
            "s1",
            "reversible_marker",
            technique_class="state-changing",
            impact=ImpactKind.STATE_CHANGING,
            rollback="حذف المورد المؤقت بنفس المسار",
        )
        plan = self.gate.submit(
            TaskPlan(
                program_id=str(self.program_id),
                scope_reference="scope-ref",
                description="خطة علامة محلية",
                steps=(step,),
                scope_assets=("127.0.0.1",),
            )
        )
        self.gate.decide(plan, "approved")
        arguments = {
            "program_id": self.program_id,
            "asset": "127.0.0.1",
            "port": self.port,
            "path": "/nubl-marker",
        }
        result = orchestrator.execute_state_change(
            run_id,
            plan,
            "s1",
            arguments,
            "127.0.0.1",
        )
        self.assertTrue(result["rollback"]["available"])
        self.assertIn("/nubl-marker", MarkerHandler.markers)

        capability = orchestrator.state_change_runner.capability_for(
            self.program_id,
            "127.0.0.1",
            TechniqueClass.STATE_CHANGING,
        )
        outcome = orchestrator.rollback_state_change(
            run_id,
            plan,
            "s1",
            capability,
            arguments=arguments,
            result=result,
        )
        self.assertTrue(outcome["rolled_back"])
        self.assertNotIn("/nubl-marker", MarkerHandler.markers)
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("state_change_rollback", actions)


class RegistryStateChangeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_tier3_and_state_changing_tools_are_registered(self):
        definitions = {
            definition.name: definition
            for definition in self.registry.definitions()
        }
        self.assertEqual(
            definitions["probe_http_options"].permission_level,
            "tier3",
        )
        self.assertEqual(
            definitions["reversible_marker"].permission_level,
            "state_changing",
        )
        self.assertEqual(definitions["reversible_marker"].max_requests, 2)

    def test_direct_execution_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.registry.execute(
                "probe_http_options",
                {"program_id": 1, "asset": "example.com"},
            )
        with self.assertRaises(PermissionError):
            self.registry.execute(
                "reversible_marker",
                {"program_id": 1, "asset": "127.0.0.1"},
            )

    def test_model_cannot_invoke_tier3_or_state_changing(self):
        nlp = NLPOrchestrator()
        prepared, rejected = nlp.prepare_tool_calls(
            [
                {
                    "name": "probe_http_options",
                    "arguments": {"program_id": 1, "asset": "example.com"},
                },
                {
                    "name": "reversible_marker",
                    "arguments": {"program_id": 1, "asset": "127.0.0.1"},
                },
            ],
            self.registry,
        )
        self.assertEqual(prepared, [])
        self.assertEqual(len(rejected), 2)


if __name__ == "__main__":
    unittest.main()
