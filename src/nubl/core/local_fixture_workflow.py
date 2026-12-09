"""Bounded local-fixture workflow for offline test runs.

This module deliberately accepts no URL and no caller-supplied worker. The
fixture transport owns the only network operation: one GET to a fixture id
already registered by the test harness. Evidence publication and SQLite
insertion are separate operations and are not claimed to be atomic.

Capability authorization is point-in-time rather than a lease. The transport
makes a second decision immediately before opening the socket, which narrows
but cannot eliminate revocation races. Shutdown is cooperative.
"""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import Any

from .database import Database
from .evidence import EvidenceStore
from .fixture_transport import FixtureCancelled, FixtureResponse, FixtureTransport
from .jobs import JobManager


@dataclass(frozen=True)
class LocalFixtureResult:
    """Terminal result of one bounded local-fixture attempt."""

    status: str
    evidence: dict[str, Any] | None = None
    error_type: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in {"completed", "failed", "cancelled"}:
            raise ValueError("invalid local fixture result status")
        if self.status == "completed" and self.evidence is None:
            raise ValueError("completed result requires evidence")
        if self.status != "completed" and self.evidence is not None:
            raise ValueError("non-completed result must not contain evidence")


class LocalFixtureWorkflow:
    """Run one test-owned fixture GET and persist response metadata only.

    The transport may receive a relative path containing a query so that a
    fixture can exercise query handling. The query is never returned or stored
    by this workflow. Response body bytes are also never stored: only their
    length and SHA-256 are retained, which is useful for synthetic assertions
    without pretending to sanitize arbitrary fixture content.
    """

    TOOL_NAME = "local-fixture-workflow"
    TOOL_VERSION = "1"
    EVIDENCE_KIND = "fixture-http-response-metadata"

    def __init__(
        self,
        database: Database,
        transport: FixtureTransport,
        evidence_store: EvidenceStore,
        *,
        program_id: int,
        capability_id: str,
        fixture_id: str,
        path: str,
    ) -> None:
        if not isinstance(database, Database):
            raise TypeError("database must be a Database")
        if not isinstance(transport, FixtureTransport):
            raise TypeError("transport must be a FixtureTransport")
        if not isinstance(evidence_store, EvidenceStore):
            raise TypeError("evidence_store must be an EvidenceStore")
        if type(program_id) is not int or program_id < 1:
            raise ValueError("program_id must be a positive integer")
        if not isinstance(capability_id, str) or not capability_id.strip():
            raise ValueError("capability_id is required")
        if not isinstance(fixture_id, str) or not fixture_id.strip():
            raise ValueError("fixture_id is required")
        if not isinstance(path, str) or not path:
            raise ValueError("path is required")
        if evidence_store.database is not database:
            raise ValueError("evidence_store must use the supplied database")
        self.database = database
        self.transport = transport
        self.evidence_store = evidence_store
        self.program_id = program_id
        self.capability_id = capability_id
        self.fixture_id = fixture_id
        self.path = path

    def _validate_binding(self) -> None:
        """Fail closed if the capability is not active and bound to this program."""
        capability = self.database.get_capability(self.capability_id)
        if (
            capability is None
            or capability.get("program_id") != self.program_id
            or capability.get("status") != "active"
            or not capability.get("approved")
        ):
            raise ValueError("capability is not bound to the requested program")
        if not any(item.get("id") == self.program_id for item in self.database.list_programs()):
            raise ValueError("program does not exist")

    @staticmethod
    def _failure(status: str) -> LocalFixtureResult:
        """Return a deliberately opaque diagnostic; inputs and exception text are unsafe."""
        return LocalFixtureResult(
            status=status,
            error_type="workflow-cancelled" if status == "cancelled" else "workflow-failure",
            detail=(
                "local fixture workflow cancelled"
                if status == "cancelled"
                else "local fixture workflow failed"
            ),
        )

    def run(self, cancel_event: threading.Event | None = None) -> LocalFixtureResult:
        """Perform one bounded GET and save only non-sensitive response metadata.

        Cancellation is checked after GET and immediately before save. A later
        cancellation can still race with publication; the saved evidence is
        retained and JobManager may record ``cancelled``. This workflow never
        deletes shared content to manufacture a status. Authorization and
        program binding are point-in-time guards, not atomic leases.
        """
        try:
            self._validate_binding()
            response: FixtureResponse = self.transport.get(
                self.fixture_id,
                self.path,
                capability_id=self.capability_id,
                cancel_event=cancel_event,
            )
            if not 200 <= response.status < 300:
                return self._failure("failed")
            # Re-check the point-in-time binding/revocation guard after the
            # request. This closes deterministic changes observed between the
            # initial guard and save, but is not an atomic transaction or lease:
            # a change after this check can still race with publication.
            self._validate_binding()
            if cancel_event is not None and cancel_event.is_set():
                return self._failure("cancelled")
            item = self.evidence_store.save(
                b"",
                kind=self.EVIDENCE_KIND,
                tool_name=self.TOOL_NAME,
                tool_version=self.TOOL_VERSION,
                program_id=self.program_id,
                asset_host="fixture.localhost",
                source_url=None,
                capability_id=self.capability_id,
                # A capability id is retained only as a correlation identifier.
                # It may itself be sensitive and is not redacted; callers must
                # never place secrets in this identifier. Metadata is not claimed
                # to be absolutely secure merely because content is synthetic.
                sensitivity="unclassified",
                metadata={
                    "http_status": response.status,
                    "body_sha256": hashlib.sha256(response.body).hexdigest(),
                    "body_length": len(response.body),
                    "synthetic_fixture": True,
                },
            )
            return LocalFixtureResult("completed", evidence=item)
        except FixtureCancelled:
            return self._failure("cancelled")
        except Exception:
            return self._failure("failed")

    def start(self, manager: JobManager) -> str:
        """Schedule this fixed operation as a local job; never accept a worker."""
        if not isinstance(manager, JobManager):
            raise TypeError("manager must be a JobManager")

        def worker(cancel_event: threading.Event) -> str:
            result = self.run(cancel_event)
            if result.status == "failed":
                raise RuntimeError("local fixture workflow failed")
            if result.status == "cancelled":
                cancel_event.set()
                return "local fixture workflow cancelled"
            return "local fixture workflow completed"

        return manager.start_local("local-fixture-get", worker)
