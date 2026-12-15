import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from storage import utc_now

_ARTIFACT_TYPES = {"source", "derived", "report", "screenshot"}
_METADATA_FIELDS = {"source_kind", "tool_name", "tool_version", "redaction_status"}
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class EvidenceStore:
    """Append-only metadata references to evidence managed by the existing DB."""

    def __init__(self, db: Any, migration_path: Path | None = None):
        self.db = db
        self.migration_path = migration_path or (
            Path(__file__).resolve().parents[2] / "migrations" / "002_runner.sql"
        )
        self.initialize()

    def initialize(self) -> None:
        try:
            script = self.migration_path.read_text(encoding="utf-8")
        except OSError as error:
            raise RuntimeError("تعذر قراءة ترحيل مخزن الأدلة.") from error

        statements = self._split_sql(script)
        if not statements:
            raise ValueError("ملف ترحيل مخزن الأدلة فارغ.")
        with self.db.connect(write=True) as connection:
            for statement in statements:
                connection.execute(statement)

    def register_artifact(
        self,
        evidence_id: int,
        artifact_type: str,
        metadata: dict[str, str] | None = None,
    ) -> int:
        if (
            isinstance(evidence_id, bool)
            or not isinstance(evidence_id, int)
            or evidence_id < 1
        ):
            raise ValueError("معرّف الدليل غير صالح.")
        if artifact_type not in _ARTIFACT_TYPES:
            raise ValueError("نوع الأثر المحلي غير مدعوم.")
        safe_metadata = self._validate_metadata({} if metadata is None else metadata)
        evidence = next(
            (item for item in self.db.evidence() if item["id"] == evidence_id),
            None,
        )
        if evidence is None:
            raise ValueError("الدليل غير موجود في قاعدة البيانات الحالية.")
        digest = str(evidence["sha256"]).lower()
        if not _SHA256_RE.fullmatch(digest):
            raise ValueError("بصمة الدليل المحفوظ غير صالحة.")

        now = utc_now()
        encoded_metadata = json.dumps(
            safe_metadata,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        payload = {
            "evidence_id": evidence_id,
            "artifact_type": artifact_type,
            "source_sha256": digest,
            "artifact_sha256": digest,
            "metadata": safe_metadata,
        }
        operation_hash = hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

        with self.db.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO runner_artifacts(evidence_id, artifact_type, "
                "source_sha256, artifact_sha256, metadata_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    evidence_id,
                    artifact_type,
                    digest,
                    digest,
                    encoded_metadata,
                    now,
                ),
            )
            artifact_id = cursor.lastrowid
            self.db._log(
                connection,
                "register",
                "runner_artifact",
                artifact_id,
                json.dumps(
                    {
                        "operation_sha256": operation_hash,
                        "source_sha256": digest,
                        "artifact_sha256": digest,
                    },
                    sort_keys=True,
                ),
            )
        return artifact_id

    def artifacts_for_evidence(self, evidence_id: int) -> list[dict[str, Any]]:
        if (
            isinstance(evidence_id, bool)
            or not isinstance(evidence_id, int)
            or evidence_id < 1
        ):
            raise ValueError("معرّف الدليل غير صالح.")
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT id, evidence_id, artifact_type, source_sha256, "
                "artifact_sha256, metadata_json, created_at "
                "FROM runner_artifacts WHERE evidence_id = ? ORDER BY id",
                (evidence_id,),
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["metadata"] = json.loads(item.pop("metadata_json"))
            results.append(item)
        return results

    def verify_evidence(self, evidence_id: int) -> dict[str, Any]:
        registered = self.artifacts_for_evidence(evidence_id)
        if not registered:
            raise ValueError("لا توجد آثار مسجلة لهذا الدليل.")
        evidence_result = next(
            (item for item in self.db.verify_evidence() if item["id"] == evidence_id),
            None,
        )
        if evidence_result is None:
            raise ValueError("الدليل غير موجود.")
        evidence = next(
            (item for item in self.db.evidence() if item["id"] == evidence_id),
            None,
        )
        if evidence is None:
            raise ValueError("الدليل غير موجود.")
        stored_digest = str(evidence["sha256"]).lower()
        return {
            "ok": evidence_result["ok"]
            and all(
                item["source_sha256"] == item["artifact_sha256"] == stored_digest
                for item in registered
            ),
            "evidence_id": evidence_id,
            "registered_artifact_count": len(registered),
            "sha256": stored_digest,
            "message": evidence_result["message"],
        }

    @staticmethod
    def _validate_metadata(metadata: dict[str, str]) -> dict[str, str]:
        if not isinstance(metadata, dict) or set(metadata) - _METADATA_FIELDS:
            raise ValueError("بيانات وصفية غير مسموحة لمخزن الأدلة.")
        safe: dict[str, str] = {}
        for key, value in metadata.items():
            if not isinstance(value, str) or len(value) > 80:
                raise ValueError("قيمة بيانات الأثر غير صالحة.")
            if re.search(r"(?i)(?:api[_-]?key|token|password|cookie|secret)", value):
                raise ValueError("لا تُخزن أسرار ضمن البيانات الوصفية.")
            safe[key] = value
        return safe

    @staticmethod
    def _split_sql(script: str) -> list[str]:
        statements: list[str] = []
        pending: list[str] = []
        for line in script.splitlines():
            pending.append(line)
            candidate = "\n".join(pending)
            if sqlite3.complete_statement(candidate):
                if candidate.strip():
                    statements.append(candidate)
                pending = []
        if any(line.strip() for line in pending):
            raise ValueError("ملف ترحيل مخزن الأدلة يحتوي SQL غير مكتمل.")
        return statements
