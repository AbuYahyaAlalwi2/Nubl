from __future__ import annotations

import inspect
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nubl.core.authorization import AuthorizationService
from nubl.core.database import Database
from nubl.core.evidence import EvidenceStore
from nubl.core.fixture_transport import FixtureCancelled, FixtureRegistry, FixtureTransport
from nubl.core.jobs import JobManager
from nubl.core.local_fixture_workflow import LocalFixtureWorkflow
from nubl.core.request_limiter import RequestLimiter


class WorkflowHandler(BaseHTTPRequestHandler):
    status = 200
    body = b"api_key=BODY-SECRET"
    delay = 0.0

    def do_GET(self):  # noqa: N802 - stdlib handler API
        if self.delay:
            time.sleep(self.delay)
        self.send_response(self.status)
        self.send_header("Set-Cookie", "session=must-not-be-stored")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):
        pass


@pytest.fixture
def setup(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), WorkflowHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    db = Database(tmp_path / "workflow.sqlite3")
    program_id = db.add_program("fixture workflow")
    db.add_asset(program_id, "fixture.localhost", "in_scope", "test-owned fixture")
    now = datetime.now(timezone.utc)
    db.create_capability(
        {
            "id": "fixture-cap",
            "program_id": program_id,
            "allowed_hosts": ["fixture.localhost"],
            "excluded_hosts": [],
            "allowed_actions": ["http_get"],
            "category": "active-safe",
            "starts_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(minutes=1)).isoformat(),
            "max_rps": 100.0,
            "max_concurrency": 1,
            "source_url": "https://fixture.example/policy",
            "approved": True,
        }
    )
    registry = FixtureRegistry()
    registry.register("owned", server)
    transport = FixtureTransport(
        registry,
        AuthorizationService(db),
        RequestLimiter(rps=100.0, max_concurrent=1),
        max_bytes=1024,
        timeout=1.0,
    )
    store = EvidenceStore(tmp_path / "evidence", db)
    workflow = LocalFixtureWorkflow(
        db,
        transport,
        store,
        program_id=program_id,
        capability_id="fixture-cap",
        fixture_id="owned",
        path="/fixture?case=ok&token=QUERY-SECRET",
    )
    yield db, workflow, transport
    server.shutdown()
    thread.join(timeout=2)
    server.server_close()
    db.close()


def test_success_gets_one_fixture_response_and_persists_program_bound_evidence(setup):
    db, workflow, transport = setup
    result = workflow.run()

    assert result.status == "completed"
    assert result.evidence is not None
    assert result.evidence["program_id"] == workflow.program_id
    assert result.evidence["capability_id"] == "fixture-cap"
    assert result.evidence["asset_host"] == "fixture.localhost"
    assert "fixture_id" not in result.evidence["metadata"]
    assert "path" not in result.evidence["metadata"]
    assert result.evidence["sensitivity"] == "unclassified"
    assert result.evidence["metadata"]["body_length"] == len(b"api_key=BODY-SECRET")
    assert result.evidence["metadata"]["body_sha256"]
    assert result.evidence["metadata"]["synthetic_fixture"] is True
    assert "response_headers" not in result.evidence["metadata"]
    assert result.evidence["source_url"] is None
    assert transport.limiter.active_count == 0
    rows = db.list_evidence()
    assert len(rows) == 1
    assert rows[0]["id"] == result.evidence["id"]
    assert workflow.evidence_store.verify(rows[0])
    assert "BODY-SECRET" not in rows[0]["metadata"]
    assert "QUERY-SECRET" not in rows[0]["metadata"]
    assert b"BODY-SECRET" not in open(rows[0]["file_path"], "rb").read()


def test_failure_is_terminal_without_evidence_or_retry(setup):
    db, workflow, transport = setup
    WorkflowHandler.status = 503
    try:
        result = workflow.run()
    finally:
        WorkflowHandler.status = 200

    assert result.status == "failed"
    assert result.error_type == "workflow-failure"
    assert result.detail == "local fixture workflow failed"
    assert result.evidence is None
    assert db.list_evidence() == []
    assert transport.limiter.active_count == 0


def test_pre_cancelled_request_is_safe_and_does_not_store_evidence(setup):
    db, workflow, transport = setup
    cancelled = threading.Event()
    cancelled.set()

    result = workflow.run(cancelled)

    assert result.status == "cancelled"
    assert result.error_type == "workflow-cancelled"
    assert result.detail == "local fixture workflow cancelled"
    assert db.list_evidence() == []
    assert transport.limiter.active_count == 0


def test_storage_failure_is_terminal_and_may_leave_unreferenced_file(setup, monkeypatch):
    db, workflow, _transport = setup

    def fail_insert(_item):
        raise RuntimeError("sqlite unavailable")

    monkeypatch.setattr(db, "insert_evidence", fail_insert)
    result = workflow.run()

    assert result.status == "failed"
    assert result.error_type == "workflow-failure"
    assert result.detail == "local fixture workflow failed"
    assert db.list_evidence() == []
    # EvidenceStore publishes the content-addressed file before the separate
    # SQLite insert; the workflow documents this non-atomic boundary.
    assert list(workflow.evidence_store.root.rglob("*.bin"))


def test_capability_program_mismatch_fails_closed_before_transport(setup, monkeypatch):
    db, workflow, transport = setup
    other_program = db.add_program("other")
    workflow = LocalFixtureWorkflow(
        db,
        transport,
        workflow.evidence_store,
        program_id=other_program,
        capability_id="fixture-cap",
        fixture_id="owned",
        path="/must-not-connect",
    )
    called = []

    def forbidden(*args, **kwargs):
        called.append((args, kwargs))
        raise AssertionError("transport must not run for a mismatched binding")

    monkeypatch.setattr(transport, "get", forbidden)
    result = workflow.run()

    assert result.status == "failed"
    assert result.error_type == "workflow-failure"
    assert result.detail == "local fixture workflow failed"
    assert called == []
    assert db.list_evidence() == []


def test_interface_does_not_accept_url_or_arbitrary_worker(setup):
    _db, workflow, _transport = setup
    parameters = inspect.signature(LocalFixtureWorkflow).parameters
    assert "url" not in parameters
    assert "worker" not in parameters
    assert "worker" not in inspect.signature(workflow.start).parameters
    with pytest.raises(TypeError):
        workflow.start(object())


def test_start_uses_local_job_lifecycle_and_records_terminal_run(setup):
    db, workflow, _transport = setup
    manager = JobManager(db, max_workers=1)
    try:
        run_id = workflow.start(manager)
        deadline = time.time() + 2
        while time.time() < deadline:
            runs = {item["id"]: item for item in db.list_runs()}
            if run_id in runs and runs[run_id]["status"] != "running":
                break
            time.sleep(0.01)
        assert runs[run_id]["status"] == "completed"
        assert len(db.list_evidence()) == 1
    finally:
        manager.close()


def test_start_records_real_workflow_failure_as_failed(setup):
    db, workflow, _transport = setup
    manager = JobManager(db, max_workers=1)
    WorkflowHandler.status = 503
    try:
        run_id = workflow.start(manager)
        deadline = time.time() + 2
        while time.time() < deadline:
            runs = {item["id"]: item for item in db.list_runs()}
            if run_id in runs and runs[run_id]["status"] != "running":
                break
            time.sleep(0.01)
        assert runs[run_id]["status"] == "failed"
        assert runs[run_id]["detail"] == "RuntimeError: local fixture workflow failed"
        assert db.list_evidence() == []
    finally:
        WorkflowHandler.status = 200
        manager.close()


def test_start_records_real_transport_cancellation_as_cancelled(setup):
    db, workflow, _transport = setup
    manager = JobManager(db, max_workers=1)
    WorkflowHandler.delay = 0.5
    try:
        run_id = workflow.start(manager)
        deadline = time.time() + 2
        while time.time() < deadline and run_id not in {item["id"] for item in db.list_runs()}:
            time.sleep(0.01)
        assert manager.stop(run_id)
        deadline = time.time() + 2
        while time.time() < deadline:
            runs = {item["id"]: item for item in db.list_runs()}
            if runs[run_id]["status"] != "running":
                break
            time.sleep(0.01)
        assert runs[run_id]["status"] == "cancelled"
        assert db.list_evidence() == []
    finally:
        WorkflowHandler.delay = 0.0
        manager.close()


def test_cancellation_during_persistence_is_cancelled_but_keeps_published_evidence(setup, monkeypatch):
    db, workflow, _transport = setup
    manager = JobManager(db, max_workers=1)
    entered = threading.Event()
    release = threading.Event()
    original_save = workflow.evidence_store.save

    def blocked_save(*args, **kwargs):
        entered.set()
        assert release.wait(2)
        return original_save(*args, **kwargs)

    monkeypatch.setattr(workflow.evidence_store, "save", blocked_save)
    try:
        run_id = workflow.start(manager)
        assert entered.wait(2)
        assert manager.stop(run_id)
        release.set()
        deadline = time.time() + 2
        while time.time() < deadline:
            runs = {item["id"]: item for item in db.list_runs()}
            if runs.get(run_id, {}).get("status") != "running":
                break
            time.sleep(0.01)
        assert runs[run_id]["status"] == "cancelled"
        # Publication already happened; never delete or mutate shared evidence
        # merely to make the terminal status look cancellation-free.
        assert len(db.list_evidence()) == 1
        assert workflow.evidence_store.verify(db.list_evidence()[0])
    finally:
        manager.close()


def test_cancellation_after_get_before_save_is_deterministic_and_stores_nothing(setup, monkeypatch):
    _db, workflow, _transport = setup
    cancelled = threading.Event()
    original_get = workflow.transport.get

    def get_then_cancel(*args, **kwargs):
        response = original_get(*args, **kwargs)
        cancelled.set()
        return response

    monkeypatch.setattr(workflow.transport, "get", get_then_cancel)
    result = workflow.run(cancelled)

    assert result.status == "cancelled"
    assert result.detail == "local fixture workflow cancelled"
    assert workflow.evidence_store.database.list_evidence() == []


def test_revoke_after_get_before_save_fails_closed_without_evidence(setup, monkeypatch):
    db, workflow, _transport = setup
    original_get = workflow.transport.get

    def get_then_revoke(*args, **kwargs):
        response = original_get(*args, **kwargs)
        assert db.revoke_capability(workflow.capability_id)
        return response

    monkeypatch.setattr(workflow.transport, "get", get_then_revoke)
    result = workflow.run()

    assert result.status == "failed"
    assert result.error_type == "workflow-failure"
    assert result.detail == "local fixture workflow failed"
    assert db.list_evidence() == []


def test_program_binding_change_after_get_before_save_fails_closed_without_evidence(
    setup, monkeypatch
):
    db, workflow, _transport = setup
    original_binding = db.get_capability
    calls = []

    def changed_binding(capability_id):
        capability = original_binding(capability_id)
        calls.append(capability_id)
        if len(calls) == 2:
            capability["program_id"] = workflow.program_id + 1
        return capability

    monkeypatch.setattr(db, "get_capability", changed_binding)
    result = workflow.run()

    assert result.status == "failed"
    assert result.error_type == "workflow-failure"
    assert db.list_evidence() == []


def test_secrets_in_path_fixture_id_and_exception_never_reach_result_evidence_or_run_detail(
    setup, monkeypatch
):
    db, workflow, _transport = setup
    path_secret = "PATH-SECRET"
    id_secret = "ID-SECRET"
    exception_secret = "EXCEPTION-SECRET"
    workflow = LocalFixtureWorkflow(
        db,
        workflow.transport,
        workflow.evidence_store,
        program_id=workflow.program_id,
        capability_id=workflow.capability_id,
        fixture_id=id_secret,
        path=f"/fixture?token={path_secret}",
    )

    def leak(*_args, **_kwargs):
        raise RuntimeError(exception_secret)

    monkeypatch.setattr(workflow.transport, "get", leak)
    result = workflow.run()
    assert result.status == "failed"
    assert result.detail == "local fixture workflow failed"
    assert result.error_type == "workflow-failure"
    assert all(secret not in repr(result) for secret in (path_secret, id_secret, exception_secret))
    assert db.list_evidence() == []

    manager = JobManager(db, max_workers=1)
    try:
        run_id = workflow.start(manager)
        deadline = time.time() + 2
        while time.time() < deadline:
            runs = {item["id"]: item for item in db.list_runs()}
            if runs.get(run_id, {}).get("status") != "running":
                break
            time.sleep(0.01)
        detail = runs[run_id]["detail"]
        assert all(secret not in detail for secret in (path_secret, id_secret, exception_secret))
    finally:
        manager.close()


def test_invalid_fixture_path_is_reported_as_safe_failure_without_evidence(setup):
    db, workflow, _transport = setup
    invalid = LocalFixtureWorkflow(
        db,
        workflow.transport,
        workflow.evidence_store,
        program_id=workflow.program_id,
        capability_id=workflow.capability_id,
        fixture_id=workflow.fixture_id,
        path="http://127.0.0.1/escape",
    )

    result = invalid.run()

    assert result.status == "failed"
    assert result.error_type == "workflow-failure"
    assert result.detail == "local fixture workflow failed"
    assert "escape" not in repr(result)
    assert db.list_evidence() == []
