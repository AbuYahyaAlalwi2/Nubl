"""V1 offline integration smoke journey.

This test intentionally uses only local SQLite and synthetic bytes.  It does not
start a server, resolve a hostname, make an HTTP request, read credentials, or
patch the production workflow.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from nubl.core.authorization import AuthorizationService
from nubl.core.database import Database
from nubl.core.derivation import DerivationEngine
from nubl.core.evidence import EvidenceStore
from nubl.core.finding_promotion import FindingPromotionService


def _capability(
    program_id: int,
    capability_id: str,
    *,
    starts_at: datetime,
    expires_at: datetime,
) -> dict[str, object]:
    return {
        "id": capability_id,
        "program_id": program_id,
        "allowed_hosts": ["*.fixture.test"],
        "excluded_hosts": ["blocked.fixture.test"],
        "allowed_actions": ["http_get"],
        "category": "active-safe",
        "starts_at": starts_at.isoformat(),
        "expires_at": expires_at.isoformat(),
        "max_rps": 1.0,
        "max_concurrency": 1,
        # Reference metadata only; no code in this test fetches it.
        "source_url": "https://fixture.test/policy",
        "approved": True,
    }


def test_v1_offline_journey_on_temporary_database(tmp_path: Path) -> None:
    """Exercise the supported V1 local journey without network or secrets."""
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        program_id = db.add_program("V1 synthetic offline program")
        db.add_asset(program_id, "api.fixture.test", "in_scope", "synthetic local asset")
        db.add_asset(program_id, "blocked.fixture.test", "out_of_scope", "explicitly excluded")

        now = datetime(2030, 1, 2, 12, 0, tzinfo=timezone.utc)
        db.create_capability(
            _capability(
                program_id,
                "v1-active",
                starts_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(minutes=1),
            )
        )

        evidence = EvidenceStore(tmp_path / "evidence", db)
        synthetic = (
            b"fixture: local-only\n"
            b"NUBL-FINDING: synthetic candidate from offline evidence\n"
        )
        item = evidence.save(
            synthetic,
            kind="synthetic-fixture",
            tool_name="v1-offline-smoke",
            tool_version="1",
            program_id=program_id,
            asset_host="api.fixture.test",
            capability_id="v1-active",
            metadata={"synthetic_fixture": True, "network": "disabled"},
        )
        assert evidence.verify(item)
        assert Path(item["file_path"]).is_file()

        authorization = AuthorizationService(db)
        allowed = authorization.decide(
            "v1-active",
            "api.fixture.test",
            "http_get",
            "active-safe",
            now=now,
        )
        assert allowed.allowed is True
        assert allowed.program_id == program_id

        derivation = DerivationEngine(db, evidence)
        first = derivation.derive([item["id"]])
        assert first.status == "candidate"
        assert first.confirmed is False
        assert first.title == "synthetic candidate from offline evidence"
        assert first.evidence_ids == (item["id"],)
        assert first.evidence_hashes == (item["sha256"],)

        replay = derivation.replay(first.id)
        assert replay.status == "candidate"
        assert replay.result_sha256 == first.result_sha256
        assert replay.title == first.title
        assert replay.evidence_ids == first.evidence_ids

        promotion = FindingPromotionService(db)
        promoted = promotion.promote(
            first.id,
            selected=True,
            reviewer_id="offline-reviewer",
            selection_note="Synthetic V1 smoke candidate reviewed locally",
        )
        assert promoted.created is True
        assert promoted.provenance["program_id"] == program_id
        assert promoted.provenance["derivation_result_sha256"] == first.result_sha256
        assert promoted.provenance["human_selection"]["selected"] is True
        assert promotion.get_provenance(promoted.finding_id) == promoted.provenance

        # The replay is another candidate, while the explicit promotion is one
        # finding; this also proves candidate semantics are not confirmation.
        assert len(derivation.list_results()) == 2
        finding = db._conn.execute(
            "SELECT status, title, evidence_ids_json FROM findings WHERE id=?",
            (promoted.finding_id,),
        ).fetchone()
        assert tuple(finding) == (
            "candidate",
            first.title,
            f'["{item["id"]}"]',
        )
        assert len(db.list_evidence()) == 1
        assert all("SECRET" not in str(row) for row in db.list_evidence())
    finally:
        db.close()


def test_v1_offline_authorization_rejects_scope_and_expired_capability(tmp_path: Path) -> None:
    """The same local authorization surface fails closed for both denials."""
    db = Database(tmp_path / "authorization.sqlite3")
    try:
        program_id = db.add_program("V1 authorization checks")
        db.add_asset(program_id, "api.fixture.test", "in_scope", "synthetic local asset")
        db.add_asset(program_id, "blocked.fixture.test", "out_of_scope", "explicitly excluded")
        now = datetime(2030, 1, 2, 12, 0, tzinfo=timezone.utc)
        db.create_capability(
            _capability(
                program_id,
                "v1-expired",
                starts_at=now - timedelta(hours=2),
                expires_at=now - timedelta(hours=1),
            )
        )
        service = AuthorizationService(db)

        expired = service.decide(
            "v1-expired", "api.fixture.test", "http_get", "active-safe", now=now
        )
        assert expired.allowed is False
        assert expired.reason == "التصريح غير ساري في هذا الوقت"

        # Use a valid capability for the scope-specific denial so the reason is
        # attributable to the explicit exclusion rather than its time window.
        db.create_capability(
            _capability(
                program_id,
                "v1-scope",
                starts_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(minutes=1),
            )
        )
        blocked = service.decide(
            "v1-scope", "blocked.fixture.test", "http_get", "active-safe", now=now
        )
        assert blocked.allowed is False
        assert blocked.reason == "الهدف مستثنى صراحة من التصريح"
    finally:
        db.close()
