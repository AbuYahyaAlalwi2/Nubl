import json
import difflib
import hashlib
import codecs
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from contextlib import closing, contextmanager

from PySide6.QtCore import QStandardPaths


ALLOWED_EVIDENCE_SUFFIXES = {".png", ".jpg", ".jpeg", ".txt", ".pdf"}
MAX_EVIDENCE_BYTES = 50 * 1024 * 1024
SCHEMA_VERSION = 21
GENESIS_HASH = "0" * 64
MAX_SCAN_IMPORT_RECORDS = 5_000
MAX_SCAN_IMPORT_BYTES = 10 * 1024 * 1024
MAX_SCAN_IMPORT_DATA_BYTES = 50 * 1024 * 1024
MAX_SCAN_IMPORT_RECORD_BYTES = 100_000
MAX_ANALYSIS_ARTIFACT_BYTES = 5 * 1024 * 1024


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path=None):
        if path is None:
            data_dir = Path(QStandardPaths.writableLocation(
                QStandardPaths.StandardLocation.AppLocalDataLocation
            ))
            data_dir.mkdir(parents=True, exist_ok=True)
            path = data_dir / "nubl.sqlite3"
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.evidence_dir = self.path.parent / "evidence"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self, write=False):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        try:
            if write:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS programs (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    platform TEXT NOT NULL DEFAULT '',
                    policy_url TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policies (
                    id INTEGER PRIMARY KEY,
                    program_id INTEGER NOT NULL REFERENCES programs(id),
                    source_url TEXT NOT NULL DEFAULT '',
                    content TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    captured_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assets (
                    id INTEGER PRIMARY KEY,
                    program_id INTEGER NOT NULL REFERENCES programs(id),
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('in_scope', 'out_of_scope', 'review')),
                    source_url TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    id INTEGER PRIMARY KEY,
                    program_id INTEGER NOT NULL REFERENCES programs(id),
                    kind TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    stored_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY,
                    program_id INTEGER NOT NULL REFERENCES programs(id),
                    evidence_id INTEGER REFERENCES evidence(id),
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK(status IN ('candidate', 'verified', 'false_positive', 'reported')),
                    confidence TEXT NOT NULL CHECK(confidence IN ('low', 'medium', 'high')),
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY,
                    action TEXT NOT NULL,
                    entity TEXT NOT NULL,
                    entity_id INTEGER,
                    details TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    previous_hash TEXT NOT NULL DEFAULT '',
                    entry_hash TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_assets_program ON assets(program_id);
                CREATE INDEX IF NOT EXISTS idx_evidence_program ON evidence(program_id);
                CREATE INDEX IF NOT EXISTS idx_findings_program ON findings(program_id);
                CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
                """
            )
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError("قاعدة البيانات أحدث من إصدار التطبيق.")
        if version < SCHEMA_VERSION and self._has_user_data():
            self._create_pre_migration_backup()
        if version < 1:
            with self.connect(write=True) as connection:
                columns = {
                    row["name"] for row in connection.execute("PRAGMA table_info(audit_log)")
                }
                if "previous_hash" not in columns:
                    connection.execute(
                        "ALTER TABLE audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''"
                    )
                if "entry_hash" not in columns:
                    connection.execute(
                        "ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
                    )
                self._migrate_evidence_paths(connection)
                connection.execute("PRAGMA user_version = 1")
            version = 1
        if version < 2:
            with self.connect(write=True) as connection:
                self._rebuild_audit_chain(connection)
                self._create_audit_triggers(connection)
                connection.execute("PRAGMA user_version = 2")
        else:
            with self.connect(write=True) as connection:
                self._create_audit_triggers(connection)
        if version < 3:
            with self.connect(write=True) as connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS conversations (
                        id INTEGER PRIMARY KEY,
                        title TEXT NOT NULL DEFAULT 'محادثة جديدة',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS messages (
                        id INTEGER PRIMARY KEY,
                        conversation_id INTEGER NOT NULL
                            REFERENCES conversations(id) ON DELETE CASCADE,
                        role TEXT NOT NULL
                            CHECK(role IN ('user', 'assistant', 'system', 'tool')),
                        content TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_conversations_updated "
                    "ON conversations(updated_at DESC)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_messages_conversation "
                    "ON messages(conversation_id, id)"
                )
                connection.execute("PRAGMA user_version = 3")
            version = 3
        if version < 4:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        id INTEGER PRIMARY KEY,
                        conversation_id INTEGER REFERENCES conversations(id),
                        status TEXT NOT NULL
                            CHECK(status IN ('planned','awaiting_approval','running','cancelled','completed','failed')),
                        task_type TEXT NOT NULL,
                        plan_json TEXT NOT NULL DEFAULT '{}',
                        provider TEXT NOT NULL DEFAULT '',
                        model TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        started_at TEXT,
                        completed_at TEXT,
                        error TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS tool_calls (
                        id INTEGER PRIMARY KEY,
                        run_id INTEGER NOT NULL REFERENCES runs(id),
                        tool_name TEXT NOT NULL,
                        tool_version TEXT NOT NULL DEFAULT '',
                        input_json TEXT NOT NULL,
                        output_json TEXT,
                        status TEXT NOT NULL
                            CHECK(status IN ('queued','running','completed','failed','cancelled')),
                        permission_level TEXT NOT NULL DEFAULT 'passive',
                        started_at TEXT,
                        completed_at TEXT,
                        error TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS capabilities (
                        id INTEGER PRIMARY KEY,
                        name TEXT NOT NULL UNIQUE,
                        description TEXT NOT NULL,
                        permission_level TEXT NOT NULL,
                        allowed_actions TEXT NOT NULL DEFAULT '[]',
                        limits_json TEXT NOT NULL DEFAULT '{}',
                        enabled INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS approvals (
                        id INTEGER PRIMARY KEY,
                        run_id INTEGER REFERENCES runs(id),
                        action_type TEXT NOT NULL,
                        scope_reference TEXT NOT NULL,
                        approved INTEGER NOT NULL DEFAULT 0,
                        approver TEXT NOT NULL DEFAULT 'user',
                        reason TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        expires_at TEXT
                    );
                    CREATE TABLE IF NOT EXISTS hypotheses (
                        id INTEGER PRIMARY KEY,
                        finding_id INTEGER REFERENCES findings(id),
                        program_id INTEGER REFERENCES programs(id),
                        statement TEXT NOT NULL,
                        evidence_json TEXT NOT NULL DEFAULT '[]',
                        verification_status TEXT NOT NULL
                            CHECK(verification_status IN ('hypothesis','testing','confirmed','rejected','false_positive')),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS reproducers (
                        id INTEGER PRIMARY KEY,
                        finding_id INTEGER NOT NULL REFERENCES findings(id),
                        title TEXT NOT NULL,
                        steps TEXT NOT NULL,
                        safe_payload TEXT NOT NULL DEFAULT '',
                        expected_result TEXT NOT NULL DEFAULT '',
                        source_provenance TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS outcomes (
                        id INTEGER PRIMARY KEY,
                        run_id INTEGER REFERENCES runs(id),
                        finding_id INTEGER REFERENCES findings(id),
                        outcome_type TEXT NOT NULL,
                        status TEXT NOT NULL,
                        details TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS model_interactions (
                        id INTEGER PRIMARY KEY,
                        run_id INTEGER REFERENCES runs(id),
                        provider TEXT NOT NULL,
                        model TEXT NOT NULL,
                        input_json TEXT NOT NULL,
                        output_json TEXT NOT NULL,
                        tool_calls_json TEXT NOT NULL DEFAULT '[]',
                        cost_estimate REAL NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS dataset_exports (
                        id INTEGER PRIMARY KEY,
                        output_path TEXT NOT NULL,
                        dataset_card_path TEXT NOT NULL,
                        record_count INTEGER NOT NULL DEFAULT 0,
                        sha256 TEXT NOT NULL,
                        source_provenance TEXT NOT NULL DEFAULT '{}',
                        reviewed INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_runs_conversation ON runs(conversation_id);
                    CREATE INDEX IF NOT EXISTS idx_tool_calls_run ON tool_calls(run_id);
                    CREATE INDEX IF NOT EXISTS idx_approvals_run ON approvals(run_id);
                    CREATE INDEX IF NOT EXISTS idx_model_run ON model_interactions(run_id);
                    """
                )
                connection.execute("PRAGMA user_version = 4")
            version = 4
        if version < 5:
            with self.connect(write=True) as connection:
                connection.execute("PRAGMA user_version = 5")
            version = 5
        if version < 6:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS scan_imports (
                        id INTEGER PRIMARY KEY,
                        program_id INTEGER NOT NULL REFERENCES programs(id),
                        source_filename TEXT NOT NULL,
                        source_format TEXT NOT NULL
                            CHECK(source_format IN ('json','sarif','csv','har')),
                        source_sha256 TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
                        records_count INTEGER NOT NULL DEFAULT 0
                            CHECK(records_count >= 0),
                        imported_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS scan_import_records (
                        id INTEGER PRIMARY KEY,
                        import_id INTEGER NOT NULL
                            REFERENCES scan_imports(id) ON DELETE CASCADE,
                        fingerprint TEXT NOT NULL,
                        duplicate INTEGER NOT NULL DEFAULT 0
                            CHECK(duplicate IN (0,1)),
                        record_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_scan_imports_program
                        ON scan_imports(program_id, imported_at DESC);
                    CREATE INDEX IF NOT EXISTS idx_scan_records_import
                        ON scan_import_records(import_id, id);
                    CREATE INDEX IF NOT EXISTS idx_scan_records_fingerprint
                        ON scan_import_records(fingerprint);
                    CREATE TRIGGER IF NOT EXISTS scan_imports_no_update
                    BEFORE UPDATE ON scan_imports
                    BEGIN
                        SELECT RAISE(ABORT, 'scan_imports is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS scan_imports_no_delete
                    BEFORE DELETE ON scan_imports
                    BEGIN
                        SELECT RAISE(ABORT, 'scan_imports is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS scan_import_records_no_update
                    BEFORE UPDATE ON scan_import_records
                    BEGIN
                        SELECT RAISE(ABORT, 'scan_import_records is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS scan_import_records_no_delete
                    BEFORE DELETE ON scan_import_records
                    BEGIN
                        SELECT RAISE(ABORT, 'scan_import_records is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 6")
            version = 6
        if version < 7:
            with self.connect(write=True) as connection:
                finding_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(findings)")
                }
                if "severity" not in finding_columns:
                    connection.execute(
                        "ALTER TABLE findings ADD COLUMN severity TEXT NOT NULL "
                        "DEFAULT 'unknown'"
                    )
                if "scope_reference" not in finding_columns:
                    connection.execute(
                        "ALTER TABLE findings ADD COLUMN scope_reference TEXT NOT NULL "
                        "DEFAULT ''"
                    )
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS pending_findings (
                        id INTEGER PRIMARY KEY,
                        program_id INTEGER NOT NULL REFERENCES programs(id),
                        source_import_id INTEGER REFERENCES scan_imports(id),
                        fingerprint TEXT NOT NULL,
                        input_sha256 TEXT NOT NULL,
                        title TEXT NOT NULL,
                        description TEXT NOT NULL DEFAULT '',
                        category TEXT NOT NULL DEFAULT '',
                        location TEXT NOT NULL DEFAULT '',
                        severity TEXT NOT NULL DEFAULT 'unknown'
                            CHECK(severity IN ('info','low','medium','high','critical','unknown')),
                        confidence_score REAL NOT NULL
                            CHECK(confidence_score >= 0 AND confidence_score <= 1),
                        confidence TEXT NOT NULL
                            CHECK(confidence IN ('low','medium','high')),
                        status TEXT NOT NULL
                            CHECK(status IN ('pending','duplicate','generic_response',
                                             'out_of_scope','unscoped')),
                        reason TEXT NOT NULL DEFAULT '',
                        related_item TEXT NOT NULL DEFAULT '',
                        evidence_hashes_json TEXT NOT NULL DEFAULT '[]',
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_pending_findings_program
                        ON pending_findings(program_id, status, id DESC);
                    CREATE INDEX IF NOT EXISTS idx_pending_findings_fingerprint
                        ON pending_findings(program_id, fingerprint);
                    CREATE TRIGGER IF NOT EXISTS pending_findings_no_update
                    BEFORE UPDATE ON pending_findings
                    BEGIN
                        SELECT RAISE(ABORT, 'pending_findings is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS pending_findings_no_delete
                    BEFORE DELETE ON pending_findings
                    BEGIN
                        SELECT RAISE(ABORT, 'pending_findings is append-only');
                    END;
                    CREATE TABLE IF NOT EXISTS analysis_artifacts (
                        id INTEGER PRIMARY KEY,
                        program_id INTEGER NOT NULL REFERENCES programs(id),
                        kind TEXT NOT NULL CHECK(kind IN ('javascript','har')),
                        source_name TEXT NOT NULL,
                        source_sha256 TEXT NOT NULL,
                        result_sha256 TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_analysis_artifacts_program
                        ON analysis_artifacts(program_id, kind, id DESC);
                    CREATE TRIGGER IF NOT EXISTS analysis_artifacts_no_update
                    BEFORE UPDATE ON analysis_artifacts
                    BEGIN
                        SELECT RAISE(ABORT, 'analysis_artifacts is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS analysis_artifacts_no_delete
                    BEFORE DELETE ON analysis_artifacts
                    BEGIN
                        SELECT RAISE(ABORT, 'analysis_artifacts is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 7")
            version = 7
        if version < 8:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS pending_finding_promotions (
                        id INTEGER PRIMARY KEY,
                        pending_finding_id INTEGER NOT NULL UNIQUE
                            REFERENCES pending_findings(id),
                        final_finding_id INTEGER NOT NULL UNIQUE
                            REFERENCES findings(id),
                        input_sha256 TEXT NOT NULL,
                        output_sha256 TEXT NOT NULL,
                        human_approved INTEGER NOT NULL CHECK(human_approved = 1),
                        created_at TEXT NOT NULL
                    );
                    CREATE TRIGGER IF NOT EXISTS pending_promotions_no_update
                    BEFORE UPDATE ON pending_finding_promotions
                    BEGIN
                        SELECT RAISE(ABORT, 'pending_finding_promotions is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS pending_promotions_no_delete
                    BEFORE DELETE ON pending_finding_promotions
                    BEGIN
                        SELECT RAISE(ABORT, 'pending_finding_promotions is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 8")
            version = 8
        if version < 9:
            with self.connect(write=True) as connection:
                interaction_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(model_interactions)")
                }
                if "cost_estimate" not in interaction_columns:
                    connection.execute(
                        "ALTER TABLE model_interactions ADD COLUMN "
                        "cost_estimate REAL NOT NULL DEFAULT 0"
                    )
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS capability_grants (
                        id INTEGER PRIMARY KEY,
                        program_id TEXT NOT NULL,
                        asset_pattern TEXT NOT NULL,
                        technique_class TEXT NOT NULL,
                        issued_by TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        signature TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_capability_grants_lookup
                        ON capability_grants(program_id, asset_pattern, id DESC);
                    CREATE TRIGGER IF NOT EXISTS capability_grants_no_update
                    BEFORE UPDATE ON capability_grants
                    BEGIN
                        SELECT RAISE(ABORT, 'capability_grants is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS capability_grants_no_delete
                    BEFORE DELETE ON capability_grants
                    BEGIN
                        SELECT RAISE(ABORT, 'capability_grants is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 9")
            version = 9
        if version < 10:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS task_plans (
                        id INTEGER PRIMARY KEY,
                        plan_id TEXT NOT NULL,
                        program_id TEXT NOT NULL,
                        scope_reference TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        fingerprint TEXT NOT NULL,
                        content_json TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        UNIQUE(plan_id, version)
                    );
                    CREATE INDEX IF NOT EXISTS idx_task_plans_lookup
                        ON task_plans(plan_id, version DESC);
                    CREATE TRIGGER IF NOT EXISTS task_plans_no_update
                    BEFORE UPDATE ON task_plans
                    BEGIN
                        SELECT RAISE(ABORT, 'task_plans is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS task_plans_no_delete
                    BEFORE DELETE ON task_plans
                    BEGIN
                        SELECT RAISE(ABORT, 'task_plans is append-only');
                    END;
                    CREATE TABLE IF NOT EXISTS plan_decisions (
                        id INTEGER PRIMARY KEY,
                        plan_id TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        fingerprint TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        approver TEXT NOT NULL,
                        reason TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_plan_decisions_lookup
                        ON plan_decisions(plan_id, version, id DESC);
                    CREATE TRIGGER IF NOT EXISTS plan_decisions_no_update
                    BEFORE UPDATE ON plan_decisions
                    BEGIN
                        SELECT RAISE(ABORT, 'plan_decisions is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS plan_decisions_no_delete
                    BEFORE DELETE ON plan_decisions
                    BEGIN
                        SELECT RAISE(ABORT, 'plan_decisions is append-only');
                    END;
                    CREATE TABLE IF NOT EXISTS plan_step_states (
                        id INTEGER PRIMARY KEY,
                        plan_id TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        step_id TEXT NOT NULL,
                        state TEXT NOT NULL,
                        note TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        UNIQUE(plan_id, version, step_id)
                    );
                    """
                )
                connection.execute("PRAGMA user_version = 10")
            version = 10
        if version < 11:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS dataset_uploads (
                        id INTEGER PRIMARY KEY,
                        repo_id TEXT NOT NULL,
                        private INTEGER NOT NULL DEFAULT 1,
                        revision TEXT NOT NULL DEFAULT '',
                        files_json TEXT NOT NULL DEFAULT '[]',
                        dataset_sha256 TEXT NOT NULL DEFAULT '',
                        record_count INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL
                            CHECK(status IN ('uploaded','refused','failed')),
                        detail TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_dataset_uploads_created
                        ON dataset_uploads(created_at DESC);
                    CREATE TRIGGER IF NOT EXISTS dataset_uploads_no_update
                    BEFORE UPDATE ON dataset_uploads
                    BEGIN
                        SELECT RAISE(ABORT, 'dataset_uploads is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS dataset_uploads_no_delete
                    BEFORE DELETE ON dataset_uploads
                    BEGIN
                        SELECT RAISE(ABORT, 'dataset_uploads is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 11")
            version = 11
        if version < 12:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TRIGGER IF NOT EXISTS evidence_no_update
                    BEFORE UPDATE ON evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'evidence is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS evidence_no_delete
                    BEFORE DELETE ON evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'evidence is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 12")
            version = 12
        # -----------------------------------------------------------------
        # v13 — جدول pending_finding_reasons منفصل
        # أسباب الثقة المرفقة بكل نتيجة محجورة (append-only مستقل).
        # لا نُعدّل pending_findings لأنه append-only محمي بـ trigger.
        # -----------------------------------------------------------------
        if version < 13:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS pending_finding_reasons (
                        id INTEGER PRIMARY KEY,
                        pending_finding_id INTEGER NOT NULL
                            REFERENCES pending_findings(id),
                        taxonomy TEXT NOT NULL
                            CHECK(taxonomy IN (
                                'rule_match','control_diff','entropy','provenance',
                                'policy_check','reviewer_note',
                                'verifier_confirmed','verifier_rejected'
                            )),
                        text TEXT NOT NULL,
                        weight REAL,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_pending_finding_reasons_finding
                        ON pending_finding_reasons(pending_finding_id, id);
                    CREATE TRIGGER IF NOT EXISTS pending_finding_reasons_no_update
                    BEFORE UPDATE ON pending_finding_reasons
                    BEGIN
                        SELECT RAISE(ABORT, 'pending_finding_reasons is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS pending_finding_reasons_no_delete
                    BEFORE DELETE ON pending_finding_reasons
                    BEGIN
                        SELECT RAISE(ABORT, 'pending_finding_reasons is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 13")
            version = 13
        # -----------------------------------------------------------------
        # v14 — evidence_snapshots
        # لقطات مجمّعة للأدلة بعد كل استيراد/تحليل.
        # -----------------------------------------------------------------
        if version < 14:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS evidence_snapshots (
                        id INTEGER PRIMARY KEY,
                        program_id INTEGER NOT NULL REFERENCES programs(id),
                        captured_at TEXT NOT NULL,
                        source_kind TEXT NOT NULL
                            CHECK(source_kind IN (
                                'scan_import','analysis','manual','har','javascript'
                            )),
                        source_hash TEXT NOT NULL
                            CHECK(length(source_hash) = 64
                                  AND source_hash NOT GLOB '*[^a-f0-9]*'),
                        record_count INTEGER NOT NULL DEFAULT 0
                            CHECK(record_count >= 0),
                        manifest_sha256 TEXT NOT NULL
                            CHECK(length(manifest_sha256) = 64
                                  AND manifest_sha256 NOT GLOB '*[^a-f0-9]*')
                    );
                    CREATE INDEX IF NOT EXISTS idx_evidence_snapshots_program
                        ON evidence_snapshots(program_id, captured_at DESC);
                    CREATE TRIGGER IF NOT EXISTS evidence_snapshots_no_update
                    BEFORE UPDATE ON evidence_snapshots
                    BEGIN
                        SELECT RAISE(ABORT, 'evidence_snapshots is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS evidence_snapshots_no_delete
                    BEFORE DELETE ON evidence_snapshots
                    BEGIN
                        SELECT RAISE(ABORT, 'evidence_snapshots is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 14")
            version = 14
        # -----------------------------------------------------------------
        # v15 — sourcemap_files
        # ملفات المصادر المُعاد بناؤها من Source Maps.
        # -----------------------------------------------------------------
        if version < 15:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS sourcemap_files (
                        id INTEGER PRIMARY KEY,
                        evidence_id INTEGER NOT NULL REFERENCES evidence(id),
                        snapshot_id INTEGER REFERENCES evidence_snapshots(id),
                        source_name TEXT NOT NULL,
                        source_path TEXT NOT NULL,
                        sha256 TEXT NOT NULL
                            CHECK(length(sha256) = 64
                                  AND sha256 NOT GLOB '*[^a-f0-9]*'),
                        size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
                        has_secrets INTEGER NOT NULL DEFAULT 0
                            CHECK(has_secrets IN (0,1)),
                        has_internal_refs INTEGER NOT NULL DEFAULT 0
                            CHECK(has_internal_refs IN (0,1)),
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_sourcemap_files_evidence
                        ON sourcemap_files(evidence_id, id);
                    CREATE TRIGGER IF NOT EXISTS sourcemap_files_no_update
                    BEFORE UPDATE ON sourcemap_files
                    BEGIN
                        SELECT RAISE(ABORT, 'sourcemap_files is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS sourcemap_files_no_delete
                    BEFORE DELETE ON sourcemap_files
                    BEGIN
                        SELECT RAISE(ABORT, 'sourcemap_files is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 15")
            version = 15
        # -----------------------------------------------------------------
        # v16 — reason_weights
        # أوزان أسباب الثقة، قابلة للتعديل من الإعدادات.
        # -----------------------------------------------------------------
        if version < 16:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS reason_weights (
                        id INTEGER PRIMARY KEY,
                        taxonomy TEXT NOT NULL UNIQUE
                            CHECK(taxonomy IN (
                                'rule_match','control_diff','entropy','provenance',
                                'policy_check','reviewer_note',
                                'verifier_confirmed','verifier_rejected'
                            )),
                        weight REAL NOT NULL
                            CHECK(weight >= -1.0 AND weight <= 1.0),
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                # أدخل الأوزان الافتراضية (تُدرج مرة واحدة فقط)
                defaults = [
                    ("rule_match",         0.40),
                    ("control_diff",       0.30),
                    ("entropy",            0.15),
                    ("provenance",         0.10),
                    ("policy_check",       0.05),
                    ("reviewer_note",      0.00),
                    ("verifier_confirmed", 0.20),
                    ("verifier_rejected", -0.50),
                ]
                now = utc_now()
                for taxonomy, weight in defaults:
                    connection.execute(
                        "INSERT OR IGNORE INTO reason_weights(taxonomy, weight, updated_at) "
                        "VALUES (?, ?, ?)",
                        (taxonomy, weight, now),
                    )
                connection.execute("PRAGMA user_version = 16")
            version = 16
        # -----------------------------------------------------------------
        # v17 — behavior_fingerprints
        # بصمة السلوك الأمني لنقطة نهاية ضمن Snapshot.
        # -----------------------------------------------------------------
        if version < 17:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS behavior_fingerprints (
                        id INTEGER PRIMARY KEY,
                        snapshot_id INTEGER NOT NULL
                            REFERENCES evidence_snapshots(id),
                        program_id INTEGER NOT NULL REFERENCES programs(id),
                        endpoint_identity TEXT NOT NULL,
                        status_class TEXT NOT NULL,
                        security_headers_present TEXT NOT NULL DEFAULT '[]',
                        auth_state TEXT NOT NULL DEFAULT 'unknown'
                            CHECK(auth_state IN ('public','auth_required','unknown')),
                        size_bucket TEXT NOT NULL
                            CHECK(size_bucket IN ('<1KB','1-10KB','10-100KB','>100KB','unknown')),
                        content_type_family TEXT NOT NULL DEFAULT 'other'
                            CHECK(content_type_family IN (
                                'json','html','xml','text','binary','other'
                            )),
                        debug_patterns_present INTEGER NOT NULL DEFAULT 0
                            CHECK(debug_patterns_present IN (0,1)),
                        raw_meta_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_behavior_fingerprints_snapshot
                        ON behavior_fingerprints(snapshot_id, endpoint_identity);
                    CREATE INDEX IF NOT EXISTS idx_behavior_fingerprints_program
                        ON behavior_fingerprints(program_id, endpoint_identity);
                    CREATE TRIGGER IF NOT EXISTS behavior_fingerprints_no_update
                    BEFORE UPDATE ON behavior_fingerprints
                    BEGIN
                        SELECT RAISE(ABORT, 'behavior_fingerprints is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS behavior_fingerprints_no_delete
                    BEFORE DELETE ON behavior_fingerprints
                    BEGIN
                        SELECT RAISE(ABORT, 'behavior_fingerprints is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 17")
            version = 17
        # -----------------------------------------------------------------
        # v18 — local Nubl owner authentication (credentials never leave SQLite).
        # -----------------------------------------------------------------
        if version < 18:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS nubl_local_account (
                        id INTEGER PRIMARY KEY CHECK(id = 1),
                        name TEXT NOT NULL,
                        email TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        password_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS nubl_local_sessions (
                        token_hash TEXT PRIMARY KEY,
                        account_id INTEGER NOT NULL
                            REFERENCES nubl_local_account(id),
                        created_at TEXT NOT NULL,
                        revoked_at TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_nubl_local_sessions_account
                        ON nubl_local_sessions(account_id, revoked_at);
                    """
                )
                connection.execute("PRAGMA user_version = 18")
            version = 18
        # -----------------------------------------------------------------
        # v19 — read-only external integrations and immutable scope snapshots.
        # -----------------------------------------------------------------
        if version < 19:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS integration_connections (
                        integration_id TEXT PRIMARY KEY,
                        category TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'disconnected'
                            CHECK(status IN ('connected','disconnected','error')),
                        username TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        last_test_at TEXT,
                        last_sync_at TEXT,
                        sync_settings_json TEXT NOT NULL DEFAULT '{}',
                        last_error_code TEXT NOT NULL DEFAULT '',
                        last_error TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS integration_errors (
                        id INTEGER PRIMARY KEY,
                        integration_id TEXT NOT NULL,
                        error_code TEXT NOT NULL,
                        message TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_integration_errors_recent
                        ON integration_errors(integration_id, created_at DESC);
                    CREATE TABLE IF NOT EXISTS integration_programs (
                        id INTEGER PRIMARY KEY,
                        integration_id TEXT NOT NULL,
                        external_program_id TEXT NOT NULL,
                        source_record_id TEXT NOT NULL,
                        handle TEXT NOT NULL,
                        name TEXT NOT NULL,
                        program_url TEXT NOT NULL,
                        policy TEXT NOT NULL DEFAULT '',
                        scope_type TEXT NOT NULL DEFAULT 'unknown',
                        restrictions_json TEXT NOT NULL DEFAULT '[]',
                        reward_json TEXT NOT NULL DEFAULT '{}',
                        local_program_id INTEGER REFERENCES programs(id),
                        latest_version INTEGER NOT NULL DEFAULT 0,
                        access_status TEXT NOT NULL DEFAULT 'available'
                            CHECK(access_status IN ('available','unavailable')),
                        scope_status TEXT NOT NULL DEFAULT 'unknown'
                            CHECK(scope_status IN ('available','unavailable','unknown')),
                        last_synced_at TEXT,
                        source_provenance_json TEXT NOT NULL DEFAULT '{}',
                        UNIQUE(integration_id, external_program_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_integration_programs_local
                        ON integration_programs(local_program_id);
                    CREATE TABLE IF NOT EXISTS integration_program_versions (
                        id INTEGER PRIMARY KEY,
                        integration_program_id INTEGER NOT NULL
                            REFERENCES integration_programs(id),
                        version INTEGER NOT NULL,
                        snapshot_hash TEXT NOT NULL,
                        content_json TEXT NOT NULL,
                        source_record_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        UNIQUE(integration_program_id, version)
                    );
                    CREATE INDEX IF NOT EXISTS idx_integration_program_versions_hash
                        ON integration_program_versions(integration_program_id, snapshot_hash);
                    CREATE TRIGGER IF NOT EXISTS integration_program_versions_no_update
                    BEFORE UPDATE ON integration_program_versions
                    BEGIN
                        SELECT RAISE(ABORT, 'integration_program_versions is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS integration_program_versions_no_delete
                    BEFORE DELETE ON integration_program_versions
                    BEGIN
                        SELECT RAISE(ABORT, 'integration_program_versions is append-only');
                    END;
                    CREATE TABLE IF NOT EXISTS integration_scope_reviews (
                        id INTEGER PRIMARY KEY,
                        integration_program_id INTEGER NOT NULL
                            REFERENCES integration_programs(id),
                        old_version INTEGER NOT NULL DEFAULT 0,
                        new_version INTEGER NOT NULL DEFAULT 0,
                        reason TEXT NOT NULL,
                        changes_json TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'pending'
                            CHECK(status IN ('pending','reviewed')),
                        created_at TEXT NOT NULL,
                        reviewed_at TEXT,
                        review_note TEXT NOT NULL DEFAULT '',
                        UNIQUE(integration_program_id, old_version, new_version, reason)
                    );
                    CREATE INDEX IF NOT EXISTS idx_integration_scope_reviews_pending
                        ON integration_scope_reviews(status, created_at DESC);
                    CREATE TABLE IF NOT EXISTS integration_scope_blocks (
                        id INTEGER PRIMARY KEY,
                        integration_program_id INTEGER NOT NULL
                            REFERENCES integration_programs(id),
                        asset_identifier TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        source_version INTEGER NOT NULL DEFAULT 0,
                        active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
                        created_at TEXT NOT NULL,
                        UNIQUE(integration_program_id, asset_identifier)
                    );
                    CREATE INDEX IF NOT EXISTS idx_integration_scope_blocks_active
                        ON integration_scope_blocks(integration_program_id, active);
                    """
                )
                connection.execute("PRAGMA user_version = 19")
            version = 19
        # -----------------------------------------------------------------
        # v20 — versioned opportunity profiles and source-backed assessments.
        # -----------------------------------------------------------------
        if version < 20:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS opportunity_profiles (
                        profile_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        active_version INTEGER NOT NULL,
                        is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0,1)),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_opportunity_active_profile
                        ON opportunity_profiles(is_active) WHERE is_active=1;
                    CREATE TABLE IF NOT EXISTS opportunity_profile_versions (
                        profile_id TEXT NOT NULL
                            REFERENCES opportunity_profiles(profile_id),
                        version INTEGER NOT NULL,
                        config_json TEXT NOT NULL,
                        config_sha256 TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        created_by TEXT NOT NULL DEFAULT 'user',
                        PRIMARY KEY(profile_id, version)
                    );
                    CREATE TRIGGER IF NOT EXISTS opportunity_profile_versions_no_update
                    BEFORE UPDATE ON opportunity_profile_versions
                    BEGIN
                        SELECT RAISE(ABORT, 'opportunity_profile_versions is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS opportunity_profile_versions_no_delete
                    BEFORE DELETE ON opportunity_profile_versions
                    BEGIN
                        SELECT RAISE(ABORT, 'opportunity_profile_versions is append-only');
                    END;
                    CREATE TABLE IF NOT EXISTS opportunity_candidates (
                        id INTEGER PRIMARY KEY,
                        integration_id TEXT NOT NULL,
                        external_program_id TEXT NOT NULL,
                        source_record_id TEXT NOT NULL,
                        handle TEXT NOT NULL DEFAULT '',
                        name TEXT NOT NULL,
                        program_url TEXT NOT NULL DEFAULT '',
                        access_status TEXT NOT NULL DEFAULT 'unknown'
                            CHECK(access_status IN ('available','unavailable','unknown')),
                        summary_json TEXT NOT NULL DEFAULT '{}',
                        provenance_json TEXT NOT NULL DEFAULT '{}',
                        snapshot_sha256 TEXT NOT NULL,
                        first_seen_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        UNIQUE(integration_id, external_program_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_opportunity_candidates_name
                        ON opportunity_candidates(name COLLATE NOCASE);
                    CREATE TABLE IF NOT EXISTS opportunity_assessments (
                        id INTEGER PRIMARY KEY,
                        candidate_id INTEGER NOT NULL
                            REFERENCES opportunity_candidates(id),
                        profile_id TEXT NOT NULL,
                        profile_version INTEGER NOT NULL,
                        candidate_sha256 TEXT NOT NULL,
                        assessment_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(profile_id, profile_version)
                            REFERENCES opportunity_profile_versions(profile_id, version),
                        UNIQUE(candidate_id, profile_id, profile_version, candidate_sha256)
                    );
                    CREATE INDEX IF NOT EXISTS idx_opportunity_assessments_latest
                        ON opportunity_assessments(candidate_id, created_at DESC);
                    CREATE TRIGGER IF NOT EXISTS opportunity_assessments_no_update
                    BEFORE UPDATE ON opportunity_assessments
                    BEGIN
                        SELECT RAISE(ABORT, 'opportunity_assessments is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS opportunity_assessments_no_delete
                    BEFORE DELETE ON opportunity_assessments
                    BEGIN
                        SELECT RAISE(ABORT, 'opportunity_assessments is append-only');
                    END;
                    """
                )
                connection.execute("PRAGMA user_version = 20")
            version = 20
        # -----------------------------------------------------------------
        # v21 — persistent approved-task schedules and emergency-stop state.
        # -----------------------------------------------------------------
        if version < 21:
            with self.connect(write=True) as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS task_schedules (
                        id INTEGER PRIMARY KEY,
                        plan_id TEXT NOT NULL,
                        plan_version INTEGER NOT NULL CHECK(plan_version > 0),
                        plan_fingerprint TEXT NOT NULL,
                        program_id TEXT NOT NULL,
                        interval_seconds INTEGER NOT NULL
                            CHECK(interval_seconds BETWEEN 1 AND 604800),
                        next_run_at TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active'
                            CHECK(status IN ('active','running','paused','cancelled')),
                        retry_count INTEGER NOT NULL DEFAULT 0 CHECK(retry_count >= 0),
                        max_retries INTEGER NOT NULL DEFAULT 3
                            CHECK(max_retries BETWEEN 0 AND 10),
                        last_run_id INTEGER REFERENCES runs(id),
                        last_status TEXT NOT NULL DEFAULT '',
                        last_error TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_task_schedules_due
                        ON task_schedules(status, next_run_at, id);
                    CREATE INDEX IF NOT EXISTS idx_task_schedules_program
                        ON task_schedules(program_id, id DESC);
                    CREATE TABLE IF NOT EXISTS task_schedule_events (
                        id INTEGER PRIMARY KEY,
                        schedule_id INTEGER NOT NULL REFERENCES task_schedules(id),
                        event TEXT NOT NULL,
                        details_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_task_schedule_events_schedule
                        ON task_schedule_events(schedule_id, id DESC);
                    CREATE TRIGGER IF NOT EXISTS task_schedule_events_no_update
                    BEFORE UPDATE ON task_schedule_events
                    BEGIN
                        SELECT RAISE(ABORT, 'task_schedule_events is append-only');
                    END;
                    CREATE TRIGGER IF NOT EXISTS task_schedule_events_no_delete
                    BEFORE DELETE ON task_schedule_events
                    BEGIN
                        SELECT RAISE(ABORT, 'task_schedule_events is append-only');
                    END;
                    CREATE TABLE IF NOT EXISTS task_scheduler_control (
                        id INTEGER PRIMARY KEY CHECK(id = 1),
                        emergency_stopped INTEGER NOT NULL DEFAULT 0
                            CHECK(emergency_stopped IN (0,1)),
                        updated_at TEXT NOT NULL
                    );
                    INSERT OR IGNORE INTO task_scheduler_control
                        (id, emergency_stopped, updated_at)
                        VALUES (1, 0, '');
                    """
                )
                connection.execute("PRAGMA user_version = 21")
            version = 21
        audit_result = self.verify_audit_chain()
        if not audit_result["ok"]:
            raise RuntimeError("فشل فحص سجل التدقيق: {}".format(audit_result["message"]))

    def _has_user_data(self):
        with self.connect() as connection:
            for table in ("programs", "policies", "assets", "evidence", "findings", "audit_log"):
                if connection.execute("SELECT 1 FROM " + table + " LIMIT 1").fetchone():
                    return True
        return False

    def _migrate_evidence_paths(self, connection):
        root = self.path.parent.resolve()
        evidence_root = self.evidence_dir.resolve()
        records = connection.execute(
            "SELECT id, stored_path FROM evidence ORDER BY id"
        ).fetchall()
        for record in records:
            stored = Path(record["stored_path"])
            if stored.is_absolute():
                original = stored.resolve()
                if self._is_within(original, evidence_root):
                    target = original
                elif original.is_file():
                    self.evidence_dir.mkdir(parents=True, exist_ok=True)
                    target = self.evidence_dir / (
                        uuid.uuid4().hex + (original.suffix.lower() or ".bin")
                    )
                    shutil.copyfile(original, target)
                else:
                    target = self.evidence_dir / (
                        "missing-{}{}".format(record["id"], stored.suffix.lower())
                    )
            else:
                target = (root / stored).resolve()
                if not self._is_within(target, evidence_root):
                    raise RuntimeError("تعذر ترحيل مسار دليل خارج مجلد الأدلة.")
            relative = target.relative_to(root).as_posix()
            connection.execute(
                "UPDATE evidence SET stored_path = ? WHERE id = ?",
                (relative, record["id"]),
            )

    @staticmethod
    def _is_within(path, parent):
        try:
            return os.path.commonpath((str(path), str(parent))) == str(parent)
        except ValueError:
            return False

    @staticmethod
    def _audit_digest(previous_hash, entry):
        payload = json.dumps(
            {
                "id": entry["id"],
                "action": entry["action"],
                "entity": entry["entity"],
                "entity_id": entry["entity_id"],
                "details": entry["details"],
                "created_at": entry["created_at"],
                "previous_hash": previous_hash,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _rebuild_audit_chain(self, connection):
        previous_hash = GENESIS_HASH
        rows = connection.execute(
            "SELECT id, action, entity, entity_id, details, created_at "
            "FROM audit_log ORDER BY id"
        ).fetchall()
        for row in rows:
            entry = dict(row)
            entry_hash = self._audit_digest(previous_hash, entry)
            connection.execute(
                "UPDATE audit_log SET previous_hash = ?, entry_hash = ? WHERE id = ?",
                (previous_hash, entry_hash, row["id"]),
            )
            previous_hash = entry_hash

    @staticmethod
    def _create_audit_triggers(connection):
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS audit_log_no_update
            BEFORE UPDATE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log is append-only');
            END
            """
        )
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
            BEFORE DELETE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log is append-only');
            END
            """
        )

    def _create_pre_migration_backup(self):
        destination = self.path.with_name(
            "{}.pre-migration-{}.zip".format(
                self.path.stem, datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            )
        )
        with tempfile.TemporaryDirectory(dir=self.path.parent) as temp_dir:
            snapshot = Path(temp_dir) / self.path.name
            self.backup(snapshot)
            files = []
            with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.write(snapshot, self.path.name)
                files.append(self._manifest_entry(snapshot, self.path.name))
                with closing(sqlite3.connect(snapshot)) as connection:
                    rows = connection.execute(
                        "SELECT id, stored_path FROM evidence ORDER BY id"
                    ).fetchall()
                seen = set()
                for evidence_id, stored_path in rows:
                    candidate = Path(stored_path)
                    if not candidate.is_absolute():
                        candidate = self.path.parent / candidate
                    candidate = candidate.resolve()
                    if candidate in seen or not candidate.is_file():
                        continue
                    seen.add(candidate)
                    archive_name = "legacy_evidence/{}-{}".format(
                        evidence_id, candidate.name
                    )
                    archive.write(candidate, archive_name, compress_type=zipfile.ZIP_STORED)
                    files.append(self._manifest_entry(candidate, archive_name))
            manifest = {
                "format": "Nubl pre-migration backup",
                "created_at": utc_now(),
                "files": files,
            }
            with zipfile.ZipFile(destination, "a", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    "manifest.json",
                    json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2),
                )

    @staticmethod
    def _manifest_entry(path, archive_path):
        digest = hashlib.sha256()
        size = 0
        with Path(path).open("rb") as source:
            while True:
                block = source.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                digest.update(block)
        return {
            "archive_path": archive_path,
            "sha256": digest.hexdigest(),
            "size_bytes": size,
        }

    @staticmethod
    def _redact_audit_details(value):
        return re.sub(
            r"(?i)\b(api[_-]?key|access[_-]?token|token|client[_-]?secret|"
            r"secret[_-]?access[_-]?key|private[_-]?key|password|secret|cookie|"
            r"authorization)\b\s*['\"]?\s*[:=]\s*['\"]?[^\s'\",;}]+",
            "[REDACTED]",
            str(value),
        )

    @staticmethod
    def _value(value, field):
        value = value.strip()
        if not value:
            raise ValueError("{} مطلوب.".format(field))
        return value

    def _relative_evidence_path(self, path):
        resolved = Path(path).resolve()
        if not self._is_within(resolved, self.evidence_dir.resolve()):
            raise ValueError("مسار الدليل خارج مجلد الأدلة.")
        return resolved.relative_to(self.path.parent.resolve()).as_posix()

    def resolve_evidence_path(self, stored_path):
        stored = Path(stored_path)
        if stored.is_absolute():
            resolved = stored.resolve()
        else:
            resolved = (self.path.parent / stored).resolve()
        if not self._is_within(resolved, self.evidence_dir.resolve()):
            raise ValueError("مسار الدليل غير آمن أو خارج مجلد الأدلة.")
        return resolved

    @staticmethod
    def _validate_evidence_file(path):
        path = Path(path)
        suffix = path.suffix.lower()
        if suffix not in ALLOWED_EVIDENCE_SUFFIXES:
            raise ValueError("نوع ملف الدليل غير مسموح.")
        size = path.stat().st_size
        if size <= 0 or size > MAX_EVIDENCE_BYTES:
            raise ValueError("حجم الدليل فارغ أو يتجاوز الحد الأقصى (50 MiB).")
        with path.open("rb") as source:
            header = source.read(8)
        if suffix == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("محتوى الملف لا يطابق صيغة PNG.")
        if suffix in {".jpg", ".jpeg"} and not header.startswith(b"\xff\xd8\xff"):
            raise ValueError("محتوى الملف لا يطابق صيغة JPEG.")
        if suffix == ".pdf" and not header.startswith(b"%PDF-"):
            raise ValueError("محتوى الملف لا يطابق صيغة PDF.")
        if suffix == ".txt":
            decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
            try:
                with path.open("rb") as source:
                    while True:
                        block = source.read(64 * 1024)
                        if not block:
                            break
                        if b"\x00" in block:
                            raise ValueError("ملف النص يحتوي بيانات ثنائية غير مسموحة.")
                        decoder.decode(block)
                    decoder.decode(b"", final=True)
            except UnicodeDecodeError as error:
                raise ValueError("ملف النص ليس بترميز UTF-8 صالح.") from error

    def verify_evidence(self):
        results = []
        for item in self.evidence():
            result = {
                "id": item["id"],
                "file_name": item["file_name"],
                "ok": False,
                "message": "",
            }
            try:
                path = self.resolve_evidence_path(item["stored_path"])
                self._validate_evidence_file(path)
                digest = hashlib.sha256()
                size = 0
                with path.open("rb") as source:
                    while True:
                        block = source.read(1024 * 1024)
                        if not block:
                            break
                        size += len(block)
                        digest.update(block)
                if size != item["size_bytes"] or digest.hexdigest() != item["sha256"]:
                    raise ValueError("الحجم أو بصمة SHA-256 لا يطابق السجل.")
                result["ok"] = True
                result["message"] = "سليم"
            except (OSError, ValueError) as error:
                result["message"] = str(error)
            results.append(result)
        return results

    def verify_audit_chain(self):
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, action, entity, entity_id, details, created_at, "
                "previous_hash, entry_hash FROM audit_log ORDER BY id"
            ).fetchall()
        previous_hash = GENESIS_HASH
        for row in rows:
            entry = {
                key: row[key]
                for key in ("id", "action", "entity", "entity_id", "details", "created_at")
            }
            expected_hash = self._audit_digest(previous_hash, entry)
            if row["previous_hash"] != previous_hash or row["entry_hash"] != expected_hash:
                return {
                    "ok": False,
                    "message": "اختلاف في سجل التدقيق عند السجل رقم {}.".format(row["id"]),
                    "head": previous_hash,
                }
            previous_hash = expected_hash
        return {"ok": True, "message": "سلسلة سجل التدقيق سليمة.", "head": previous_hash}

    def verify_database(self):
        with self.connect() as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise ValueError("فشل فحص سلامة قاعدة البيانات: {}".format(integrity))
            if connection.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("قاعدة البيانات تحتوي علاقات بمفاتيح أجنبية غير سليمة.")
        return {"ok": True, "message": "قاعدة البيانات سليمة."}

    @staticmethod
    def _log(connection, action, entity, entity_id, details=""):
        previous = connection.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["entry_hash"] if previous else GENESIS_HASH
        entry = {
            "id": connection.execute(
                "SELECT COALESCE(MAX(id), 0) + 1 FROM audit_log"
            ).fetchone()[0],
            "action": action,
            "entity": entity,
            "entity_id": entity_id,
            "details": Database._redact_audit_details(details),
            "created_at": utc_now(),
        }
        entry_hash = Database._audit_digest(previous_hash, entry)
        connection.execute(
            "INSERT INTO audit_log(id, action, entity, entity_id, details, created_at, "
            "previous_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entry["id"],
                entry["action"],
                entry["entity"],
                entry["entity_id"],
                entry["details"],
                entry["created_at"],
                previous_hash,
                entry_hash,
            ),
        )

    @staticmethod
    def _rows(connection, query, values=()):
        return [dict(row) for row in connection.execute(query, values).fetchall()]

    def programs(self):
        with self.connect() as connection:
            return self._rows(connection, "SELECT * FROM programs ORDER BY name COLLATE NOCASE")

    def conversations(self):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM conversations ORDER BY updated_at DESC, id DESC",
            )

    def create_conversation(self, title="محادثة جديدة"):
        title = self._value(title, "عنوان المحادثة")
        now = utc_now()
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO conversations(title, created_at, updated_at) VALUES (?, ?, ?)",
                (title[:120], now, now),
            )
            conversation_id = cursor.lastrowid
            self._log(connection, "create", "conversation", conversation_id, "new conversation")
        return conversation_id

    def add_message(self, conversation_id, role, content):
        if role not in {"user", "assistant", "system", "tool"}:
            raise ValueError("نوع الرسالة غير صالح.")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("نص الرسالة مطلوب.")
        now = utc_now()
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO messages(conversation_id, role, content, created_at) "
                "VALUES (?, ?, ?, ?)",
                (conversation_id, role, content, now),
            )
            message_id = cursor.lastrowid
            if role == "user":
                title = self._redact_audit_details(
                    " ".join(content.strip().splitlines())
                )[:80]
                updated = connection.execute(
                    "UPDATE conversations SET updated_at = ?, "
                    "title = CASE WHEN title = 'محادثة جديدة' THEN ? ELSE title END "
                    "WHERE id = ?",
                    (now, title, conversation_id),
                ).rowcount
            else:
                updated = connection.execute(
                    "UPDATE conversations SET updated_at = ? WHERE id = ?",
                    (now, conversation_id),
                ).rowcount
            if updated != 1:
                raise ValueError("المحادثة غير موجودة.")
            self._log(connection, "append", "message", message_id, "role={}".format(role))
        return message_id

    def conversation_messages(self, conversation_id):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM messages WHERE conversation_id = ? ORDER BY id",
                (conversation_id,),
            )

    def create_run(self, conversation_id, task_type, plan, provider="", model=""):
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO runs(conversation_id, status, task_type, plan_json, "
                "provider, model, created_at) VALUES (?, 'planned', ?, ?, ?, ?, ?)",
                (
                    conversation_id,
                    task_type,
                    json.dumps(plan, ensure_ascii=False),
                    provider,
                    model,
                    utc_now(),
                ),
            )
            run_id = cursor.lastrowid
            self._log(connection, "plan", "run", run_id, task_type)
        return run_id

    def update_run(self, run_id, status, error=""):
        if status not in {"planned", "awaiting_approval", "running", "cancelled", "completed", "failed"}:
            raise ValueError("حالة المهمة غير صالحة.")
        now = utc_now()
        with self.connect(write=True) as connection:
            if status == "running":
                connection.execute(
                    "UPDATE runs SET status=?, started_at=?, error='' WHERE id=?",
                    (status, now, run_id),
                )
            elif status in {"completed", "cancelled", "failed"}:
                connection.execute(
                    "UPDATE runs SET status=?, completed_at=?, error=? WHERE id=?",
                    (status, now, self._redact_audit_details(error), run_id),
                )
            else:
                connection.execute(
                    "UPDATE runs SET status=?, error=? WHERE id=?",
                    (status, self._redact_audit_details(error), run_id),
                )
            self._log(connection, status, "run", run_id, error)

    def add_tool_call(self, run_id, tool_name, input_data, permission_level="passive"):
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO tool_calls(run_id, tool_name, tool_version, input_json, "
                "status, permission_level, started_at) "
                "VALUES (?, ?, '', ?, 'queued', ?, ?)",
                (
                    run_id,
                    tool_name,
                    json.dumps(input_data, ensure_ascii=False),
                    permission_level,
                    utc_now(),
                ),
            )
            tool_call_id = cursor.lastrowid
            self._log(connection, "queue", "tool_call", tool_call_id, tool_name)
        return tool_call_id

    def finish_tool_call(self, tool_call_id, status, output=None, error=""):
        if status not in {"completed", "failed", "cancelled"}:
            raise ValueError("حالة استدعاء الأداة غير صالحة.")
        with self.connect(write=True) as connection:
            connection.execute(
                "UPDATE tool_calls SET status=?, output_json=?, completed_at=?, error=? "
                "WHERE id=?",
                (
                    status,
                    json.dumps(output, ensure_ascii=False) if output is not None else None,
                    utc_now(),
                    self._redact_audit_details(error),
                    tool_call_id,
                ),
            )
            self._log(connection, status, "tool_call", tool_call_id, error)

    def record_approval(self, run_id, action_type, scope_reference, approved, reason=""):
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO approvals(run_id, action_type, scope_reference, approved, "
                "approver, reason, created_at) VALUES (?, ?, ?, ?, 'user', ?, ?)",
                (
                    run_id,
                    action_type,
                    scope_reference,
                    1 if approved else 0,
                    reason,
                    utc_now(),
                ),
            )
            approval_id = cursor.lastrowid
            self._log(
                connection,
                "approve" if approved else "reject",
                "approval",
                approval_id,
                "{}:{}".format(action_type, scope_reference),
            )
        return approval_id

    def add_task_plan(
        self,
        plan_id,
        program_id,
        scope_reference,
        version,
        fingerprint,
        content,
        status="awaiting_approval",
    ):
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO task_plans(plan_id, program_id, scope_reference, version, "
                "fingerprint, content_json, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    plan_id,
                    str(program_id),
                    scope_reference,
                    version,
                    fingerprint,
                    json.dumps(content, ensure_ascii=False, sort_keys=True),
                    status,
                    utc_now(),
                ),
            )
            row_id = cursor.lastrowid
            self._log(
                connection,
                "plan_version",
                "task_plan",
                row_id,
                "{}:v{}:{}".format(plan_id, version, fingerprint[:12]),
            )
        return row_id

    def task_plan(self, plan_id, version=None):
        with self.connect() as connection:
            if version is None:
                row = connection.execute(
                    "SELECT * FROM task_plans WHERE plan_id = ? "
                    "ORDER BY version DESC LIMIT 1",
                    (plan_id,),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM task_plans WHERE plan_id = ? AND version = ?",
                    (plan_id, version),
                ).fetchone()
        return dict(row) if row else None

    def task_plan_versions(self, plan_id):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM task_plans WHERE plan_id = ? ORDER BY version",
                (plan_id,),
            )

    def task_plans(self, program_id=None, limit=100):
        with self.connect() as connection:
            if program_id is None:
                return self._rows(
                    connection,
                    "SELECT * FROM task_plans ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
            return self._rows(
                connection,
                "SELECT * FROM task_plans WHERE program_id = ? "
                "ORDER BY id DESC LIMIT ?",
                (str(program_id), limit),
            )

    def record_plan_decision(
        self,
        plan_id,
        version,
        fingerprint,
        decision,
        reason="",
        approver="user",
    ):
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO plan_decisions(plan_id, version, fingerprint, decision, "
                "approver, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    plan_id,
                    version,
                    fingerprint,
                    decision,
                    approver,
                    reason,
                    utc_now(),
                ),
            )
            decision_id = cursor.lastrowid
            self._log(
                connection,
                "plan_decision",
                "task_plan",
                decision_id,
                "{}:v{}:{}".format(plan_id, version, decision),
            )
        return decision_id

    def plan_decision(self, plan_id, version=None):
        with self.connect() as connection:
            if version is None:
                row = connection.execute(
                    "SELECT * FROM plan_decisions WHERE plan_id = ? "
                    "ORDER BY version DESC, id DESC LIMIT 1",
                    (plan_id,),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM plan_decisions WHERE plan_id = ? AND version = ? "
                    "ORDER BY id DESC LIMIT 1",
                    (plan_id, version),
                ).fetchone()
        return dict(row) if row else None

    def plan_decisions(self, plan_id=None, limit=200):
        with self.connect() as connection:
            if plan_id is None:
                return self._rows(
                    connection,
                    "SELECT * FROM plan_decisions ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
            return self._rows(
                connection,
                "SELECT * FROM plan_decisions WHERE plan_id = ? "
                "ORDER BY version, id",
                (plan_id,),
            )

    def set_plan_step_state(self, plan_id, version, step_id, state, note=""):
        with self.connect(write=True) as connection:
            connection.execute(
                "INSERT INTO plan_step_states(plan_id, version, step_id, state, note, "
                "updated_at) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(plan_id, version, step_id) DO UPDATE SET "
                "state = excluded.state, note = excluded.note, "
                "updated_at = excluded.updated_at",
                (plan_id, version, str(step_id), state, note, utc_now()),
            )

    def plan_step_states(self, plan_id, version=None):
        with self.connect() as connection:
            if version is None:
                row = connection.execute(
                    "SELECT MAX(version) AS version FROM plan_step_states "
                    "WHERE plan_id = ?",
                    (plan_id,),
                ).fetchone()
                version = row["version"] if row and row["version"] is not None else 0
            rows = self._rows(
                connection,
                "SELECT * FROM plan_step_states WHERE plan_id = ? AND version = ? "
                "ORDER BY id",
                (plan_id, version),
            )
        return {row["step_id"]: row for row in rows}

    def record_model_interaction(
        self,
        run_id,
        provider,
        model,
        input_data,
        output_data,
        tool_calls=None,
        cost_estimate=0.0,
    ):
        if (
            isinstance(cost_estimate, bool)
            or not isinstance(cost_estimate, (int, float))
            or cost_estimate < 0
        ):
            raise ValueError("تقدير التكلفة غير صالح.")
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO model_interactions(run_id, provider, model, input_json, "
                "output_json, tool_calls_json, cost_estimate, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    provider,
                    model,
                    json.dumps(input_data, ensure_ascii=False),
                    json.dumps(output_data, ensure_ascii=False),
                    json.dumps(tool_calls or [], ensure_ascii=False),
                    float(cost_estimate),
                    utc_now(),
                ),
            )
            interaction_id = cursor.lastrowid
            self._log(connection, "model", "model_interaction", interaction_id, provider)
        return interaction_id

    def daily_model_cost(self, day=None, provider=None):
        if day is None:
            day = datetime.now(timezone.utc).date().isoformat()
        if not isinstance(day, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
            raise ValueError("صيغة اليوم غير صالحة.")
        if provider is not None and (not isinstance(provider, str) or not provider):
            raise ValueError("معرّف المزود غير صالح.")
        query = (
            "SELECT COALESCE(SUM(cost_estimate), 0) AS total FROM model_interactions "
            "WHERE substr(created_at, 1, 10) = ?"
        )
        values = [day]
        if provider is not None:
            query += " AND provider = ?"
            values.append(provider)
        with self.connect() as connection:
            row = connection.execute(query, tuple(values)).fetchone()
        return float(row["total"] or 0.0)

    def add_capability_grant(self, capability):
        payload = capability.payload()
        if not isinstance(payload, dict) or not payload.get("id"):
            raise ValueError("حمولة التصريح غير صالحة.")
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO capability_grants(program_id, asset_pattern, "
                "technique_class, issued_by, expires_at, payload_json, signature, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    capability.program_id,
                    capability.asset_pattern,
                    capability.technique_class.value,
                    capability.issued_by,
                    capability.expires_at,
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    capability.signature,
                    utc_now(),
                ),
            )
            grant_id = cursor.lastrowid
            self._log(
                connection,
                "grant",
                "capability_grant",
                grant_id,
                "{}:{}".format(capability.asset_pattern, capability.technique_class.value),
            )
        return grant_id

    def capability_grants(self, program_id=None, limit=200):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5_000:
            raise ValueError("حد قائمة التصاريح غير صالح.")
        query = (
            "SELECT id, program_id, asset_pattern, technique_class, issued_by, "
            "expires_at, payload_json, signature, created_at FROM capability_grants"
        )
        values = ()
        if program_id is not None:
            query += " WHERE program_id = ?"
            values = (str(program_id),)
        query += " ORDER BY id DESC LIMIT ?"
        values += (limit,)
        with self.connect() as connection:
            rows = self._rows(connection, query, values)
        for row in rows:
            try:
                row["payload"] = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                row["payload"] = {}
            row.pop("payload_json", None)
        return rows

    def runs(self, limit=100):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM runs ORDER BY id DESC LIMIT ?",
                (limit,),
            )

    def add_program(self, name, platform="", policy_url="", notes=""):
        name = self._value(name, "اسم البرنامج")
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO programs(name, platform, policy_url, notes, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, platform.strip(), policy_url.strip(), notes.strip(), utc_now()),
            )
            program_id = cursor.lastrowid
            self._log(connection, "create", "program", program_id, name)
        return program_id

    def add_policy(self, program_id, source_url, content):
        content = self._value(content, "نص السياسة")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO policies(program_id, source_url, content, sha256, captured_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (program_id, source_url.strip(), content, digest, utc_now()),
            )
            policy_id = cursor.lastrowid
            self._log(connection, "snapshot", "policy", policy_id, digest)
        return policy_id

    def add_policy_capture(self, program_id, source_url, content, screenshot):
        content = self._value(content, "نص السياسة")
        if not screenshot or len(screenshot) > MAX_EVIDENCE_BYTES:
            raise ValueError("لقطة الشاشة فارغة أو تتجاوز الحد الأقصى.")
        stored = self.evidence_dir / (uuid.uuid4().hex + ".png")
        temp_screenshot = stored.with_name(stored.stem + ".tmp.png")
        policy_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        evidence_hash = hashlib.sha256(screenshot).hexdigest()
        try:
            with temp_screenshot.open("xb") as screenshot_file:
                screenshot_file.write(screenshot)
            self._validate_evidence_file(temp_screenshot)
        except ValueError:
            temp_screenshot.unlink(missing_ok=True)
            raise
        except OSError:
            temp_screenshot.unlink(missing_ok=True)
            raise
        try:
            temp_screenshot.replace(stored)
            with self.connect(write=True) as connection:
                policy_cursor = connection.execute(
                    "INSERT INTO policies(program_id, source_url, content, sha256, captured_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (program_id, source_url.strip(), content, policy_hash, utc_now()),
                )
                evidence_cursor = connection.execute(
                    "INSERT INTO evidence(program_id, kind, file_name, stored_path, sha256, "
                    "size_bytes, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        program_id,
                        "لقطة صفحة السياسة",
                        "policy-page.png",
                        self._relative_evidence_path(stored),
                        evidence_hash,
                        len(screenshot),
                        "لقطة ملتقطة بعد قراءة يدوية لصفحة عامة.",
                        utc_now(),
                    ),
                )
                self._log(
                    connection, "snapshot", "policy", policy_cursor.lastrowid, policy_hash
                )
                self._log(
                    connection, "import", "evidence", evidence_cursor.lastrowid, evidence_hash
                )
        except (OSError, sqlite3.Error, ValueError):
            stored.unlink(missing_ok=True)
            temp_screenshot.unlink(missing_ok=True)
            raise
        return policy_cursor.lastrowid, evidence_cursor.lastrowid

    def record_audit(self, action, entity, entity_id, details=""):
        with self.connect(write=True) as connection:
            self._log(connection, action, entity, entity_id, details)

    def policies(self, program_id=None):
        query = (
            "SELECT policies.*, programs.name AS program_name FROM policies "
            "JOIN programs ON programs.id = policies.program_id"
        )
        values = ()
        if program_id is not None:
            query += " WHERE program_id = ?"
            values = (program_id,)
        query += " ORDER BY captured_at DESC, id DESC"
        with self.connect() as connection:
            return self._rows(connection, query, values)

    def policy_diff(self, program_id):
        versions = self.policies(program_id)
        if len(versions) < 2:
            return "يلزم حفظ نسختين على الأقل لمقارنة التغييرات."
        old, new = versions[1], versions[0]
        diff = difflib.unified_diff(
            old["content"].splitlines(),
            new["content"].splitlines(),
            fromfile=old["captured_at"],
            tofile=new["captured_at"],
            lineterm="",
        )
        result = "\n".join(diff)
        return result or "لا توجد تغييرات بين آخر نسختين."

    def add_asset(self, program_id, kind, value, status, source_url="", notes=""):
        value = self._value(value, "الأصل")
        if status not in {"in_scope", "out_of_scope", "review"}:
            raise ValueError("حالة النطاق غير صالحة.")
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO assets(program_id, kind, value, status, source_url, notes, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (program_id, kind, value, status, source_url.strip(), notes.strip(), utc_now()),
            )
            asset_id = cursor.lastrowid
            self._log(connection, "register", "asset", asset_id, "{}:{}".format(status, value))
        return asset_id

    def update_asset_status(self, asset_id, status):
        if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id < 1:
            raise ValueError("معرّف الأصل غير صالح.")
        if status not in {"in_scope", "out_of_scope", "review"}:
            raise ValueError("حالة النطاق غير صالحة.")
        with self.connect(write=True) as connection:
            row = connection.execute(
                "SELECT value, status FROM assets WHERE id = ?",
                (asset_id,),
            ).fetchone()
            if row is None:
                raise ValueError("الأصل غير موجود.")
            connection.execute(
                "UPDATE assets SET status = ? WHERE id = ?",
                (status, asset_id),
            )
            self._log(
                connection,
                "update_status",
                "asset",
                asset_id,
                "{}->{}".format(row["status"], status),
            )
        return {"id": asset_id, "value": row["value"], "status": status}

    def assets(self):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT assets.*, programs.name AS program_name FROM assets "
                "JOIN programs ON programs.id = assets.program_id ORDER BY assets.id DESC",
            )

    def integration_scope_blocked(self, program_id, asset=None):
        from core.integrations.repository import IntegrationRepository

        return IntegrationRepository(self).scope_blocked(program_id, asset)

    def add_evidence(self, program_id, kind, source_path, notes=""):
        source = Path(source_path)
        if not source.is_file():
            raise ValueError("ملف الدليل غير موجود.")
        if source.suffix.lower() not in ALLOWED_EVIDENCE_SUFFIXES:
            raise ValueError("الامتدادات المسموحة: PNG وJPG وTXT وPDF.")
        self._validate_evidence_file(source)
        stored = self.evidence_dir / (uuid.uuid4().hex + source.suffix.lower())
        digest = hashlib.sha256()
        copied_size = 0
        try:
            with source.open("rb") as input_file, stored.open("wb") as output_file:
                while True:
                    block = input_file.read(1024 * 1024)
                    if not block:
                        break
                    copied_size += len(block)
                    if copied_size > MAX_EVIDENCE_BYTES:
                        raise ValueError("حجم الدليل يتجاوز الحد الأقصى (50 MiB).")
                    digest.update(block)
                    output_file.write(block)
            self._validate_evidence_file(stored)
            file_hash = digest.hexdigest()
            with self.connect(write=True) as connection:
                cursor = connection.execute(
                    "INSERT INTO evidence(program_id, kind, file_name, stored_path, sha256, "
                    "size_bytes, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        program_id,
                        kind,
                        source.name,
                        self._relative_evidence_path(stored),
                        file_hash,
                        copied_size,
                        notes.strip(),
                        utc_now(),
                    ),
                )
                evidence_id = cursor.lastrowid
                self._log(connection, "import", "evidence", evidence_id, file_hash)
        except (OSError, sqlite3.Error, ValueError):
            stored.unlink(missing_ok=True)
            raise
        return evidence_id

    def evidence(self):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT evidence.*, programs.name AS program_name FROM evidence "
                "JOIN programs ON programs.id = evidence.program_id ORDER BY evidence.id DESC",
            )

    def add_finding(
        self,
        program_id,
        title,
        description,
        status,
        confidence,
        evidence_id=None,
        severity="unknown",
        scope_reference="",
    ):
        title = self._value(title, "عنوان النتيجة")
        if status not in {"candidate", "verified", "false_positive", "reported"}:
            raise ValueError("حالة النتيجة غير صالحة.")
        if confidence not in {"low", "medium", "high"}:
            raise ValueError("مستوى الثقة غير صالح.")
        if severity not in {"info", "low", "medium", "high", "critical", "unknown"}:
            raise ValueError("مستوى الخطورة غير صالح.")
        if not isinstance(scope_reference, str) or len(scope_reference) > 4096:
            raise ValueError("مرجع النطاق غير صالح.")
        scope_reference = self._sanitize_scan_text(scope_reference, 4096)
        with self.connect(write=True) as connection:
            if evidence_id is not None:
                evidence = connection.execute(
                    "SELECT program_id FROM evidence WHERE id = ?", (evidence_id,)
                ).fetchone()
                if evidence is None or evidence["program_id"] != program_id:
                    raise ValueError("الدليل المحدد لا يتبع البرنامج المختار.")
            cursor = connection.execute(
                "INSERT INTO findings(program_id, evidence_id, title, description, status, "
                "confidence, severity, scope_reference, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    program_id,
                    evidence_id,
                    title,
                    description.strip(),
                    status,
                    confidence,
                    severity,
                    scope_reference,
                    utc_now(),
                ),
            )
            finding_id = cursor.lastrowid
            self._log(connection, "record", "finding", finding_id, "{}:{}".format(status, title))
        return finding_id

    def update_finding_status(self, finding_id, status):
        if isinstance(finding_id, bool) or not isinstance(finding_id, int) or finding_id < 1:
            raise ValueError("معرّف النتيجة غير صالح.")
        if status not in {"candidate", "verified", "false_positive", "reported"}:
            raise ValueError("حالة النتيجة غير صالحة.")
        with self.connect(write=True) as connection:
            row = connection.execute(
                "SELECT title, status FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise ValueError("النتيجة غير موجودة.")
            connection.execute(
                "UPDATE findings SET status = ? WHERE id = ?",
                (status, finding_id),
            )
            self._log(
                connection,
                "update_status",
                "finding",
                finding_id,
                "{}->{}".format(row["status"], status),
            )
        return {"id": finding_id, "title": row["title"], "status": status}

    def add_pending_finding(
        self,
        program_id,
        source_import_id,
        record,
        fingerprint,
        confidence_score,
        confidence,
        status,
        reason,
        evidence_hashes=(),
        related_item="",
    ):
        if isinstance(program_id, bool) or not isinstance(program_id, int) or program_id < 1:
            raise ValueError("معرّف البرنامج غير صالح.")
        if (
            source_import_id is not None
            and (
                isinstance(source_import_id, bool)
                or not isinstance(source_import_id, int)
                or source_import_id < 1
            )
        ):
            raise ValueError("معرّف الاستيراد غير صالح.")
        if not isinstance(record, dict):
            raise ValueError("سجل النتيجة الأولية غير صالح.")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", str(fingerprint)):
            raise ValueError("بصمة النتيجة غير صالحة.")
        if (
            isinstance(confidence_score, bool)
            or not isinstance(confidence_score, (int, float))
            or not 0 <= confidence_score <= 1
        ):
            raise ValueError("درجة الثقة غير صالحة.")
        if confidence not in {"low", "medium", "high"}:
            raise ValueError("تصنيف الثقة غير صالح.")
        if status not in {
            "pending",
            "duplicate",
            "generic_response",
            "out_of_scope",
            "unscoped",
        }:
            raise ValueError("حالة الحجر غير صالحة.")
        if not isinstance(evidence_hashes, (list, tuple)) or any(
            not isinstance(item, str)
            or not re.fullmatch(r"[a-fA-F0-9]{64}", item)
            for item in evidence_hashes
        ):
            raise ValueError("بصمات الأدلة غير صالحة.")
        safe_record = self._sanitize_scan_record(record)
        input_hash = hashlib.sha256(
            json.dumps(
                safe_record,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        title = self._sanitize_scan_text(
            safe_record.get("title", "نتيجة أولية"),
            300,
        ) or "نتيجة أولية"
        description = self._sanitize_scan_text(
            safe_record.get("description", ""),
            4_000,
        )
        category = self._sanitize_scan_text(safe_record.get("category", ""), 256)
        location = self._sanitize_scan_text(safe_record.get("location", ""), 2_048)
        severity = str(safe_record.get("severity", "unknown")).lower()
        if severity not in {"info", "low", "medium", "high", "critical"}:
            severity = "unknown"
        safe_reason = self._sanitize_scan_text(reason, 1_000)
        safe_related = self._sanitize_scan_text(related_item, 128)
        now = utc_now()
        with self.connect(write=True) as connection:
            if not connection.execute(
                "SELECT 1 FROM programs WHERE id = ?", (program_id,)
            ).fetchone():
                raise ValueError("البرنامج غير موجود.")
            if source_import_id is not None and not connection.execute(
                "SELECT 1 FROM scan_imports WHERE id = ? AND program_id = ?",
                (source_import_id, program_id),
            ).fetchone():
                raise ValueError("الاستيراد لا يتبع البرنامج المحدد.")
            cursor = connection.execute(
                "INSERT INTO pending_findings(program_id, source_import_id, fingerprint, "
                "input_sha256, title, description, category, location, severity, "
                "confidence_score, confidence, status, reason, related_item, "
                "evidence_hashes_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    program_id,
                    source_import_id,
                    fingerprint.lower(),
                    input_hash,
                    title,
                    description,
                    category,
                    location,
                    severity,
                    float(confidence_score),
                    confidence,
                    status,
                    safe_reason,
                    safe_related,
                    json.dumps(
                        sorted(set(item.lower() for item in evidence_hashes)),
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
            pending_id = cursor.lastrowid
            self._log(
                connection,
                "quarantine",
                "pending_finding",
                pending_id,
                json.dumps(
                    {
                        "input_sha256": input_hash,
                        "fingerprint": fingerprint.lower(),
                        "status": status,
                    },
                    sort_keys=True,
                ),
            )
        return pending_id

    def pending_findings(self, program_id=None, limit=500):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5_000:
            raise ValueError("حد قائمة النتائج الأولية غير صالح.")
        query = "SELECT * FROM pending_findings"
        values = ()
        if program_id is not None:
            query += " WHERE program_id = ?"
            values = (program_id,)
        query += " ORDER BY id DESC LIMIT ?"
        values += (limit,)
        with self.connect() as connection:
            rows = self._rows(connection, query, values)
        for row in rows:
            row["evidence_hashes"] = json.loads(row.pop("evidence_hashes_json"))
        return rows

    def promote_pending_finding(self, pending_id, human_approved=False):
        if human_approved is not True:
            raise PermissionError("تتطلب ترقية النتيجة موافقة بشرية صريحة.")
        if (
            isinstance(pending_id, bool)
            or not isinstance(pending_id, int)
            or pending_id < 1
        ):
            raise ValueError("معرّف النتيجة المحجورة غير صالح.")

        from core.agents.scope_guard import PolicyScopeGuard

        with self.connect(write=True) as connection:
            pending = connection.execute(
                "SELECT * FROM pending_findings WHERE id = ?",
                (pending_id,),
            ).fetchone()
            if pending is None:
                raise ValueError("النتيجة المحجورة غير موجودة.")
            if pending["status"] != "pending":
                raise PermissionError(
                    "لا يمكن ترقية نتيجة مكررة أو عامة أو خارج النطاق أو غير محسومة."
                )
            if connection.execute(
                "SELECT 1 FROM pending_finding_promotions "
                "WHERE pending_finding_id = ?",
                (pending_id,),
            ).fetchone():
                raise ValueError("سبق ترقية هذه النتيجة المحجورة.")
            location = pending["location"]
            if not location:
                raise PermissionError("لا يمكن الترقية دون مرجع نطاق مسجل.")
            scope = PolicyScopeGuard().check_url(
                pending["program_id"],
                location,
                self,
            )
            if scope["status"] != "recorded_in_scope":
                raise PermissionError(
                    "لم يعد المرجع مطابقاً لنطاق مسجل؛ لا يمكن الترقية."
                )

            evidence_hashes = json.loads(pending["evidence_hashes_json"])
            description_parts = [
                pending["description"].strip(),
                "ملاحظة الحجر: " + pending["reason"].strip(),
                "مرشح غير مؤكد أُضيف بعد موافقة بشرية؛ يلزم تحقق مستقل.",
            ]
            if evidence_hashes:
                description_parts.append(
                    "مراجع بصمات الأدلة: " + ", ".join(evidence_hashes)
                )
            title = self._sanitize_scan_text(pending["title"], 300)
            description = self._sanitize_scan_text(
                "\n\n".join(part for part in description_parts if part),
                4_000,
            )
            scope_reference = self._sanitize_scan_text(location, 4_096)
            input_payload = {
                "pending_id": pending_id,
                "input_sha256": pending["input_sha256"],
                "fingerprint": pending["fingerprint"],
                "scope_reference": scope_reference,
            }
            input_sha256 = hashlib.sha256(
                json.dumps(
                    input_payload,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            output_payload = {
                "program_id": pending["program_id"],
                "title": title,
                "description": description,
                "status": "candidate",
                "confidence": pending["confidence"],
                "severity": pending["severity"],
                "scope_reference": scope_reference,
            }
            output_sha256 = hashlib.sha256(
                json.dumps(
                    output_payload,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            cursor = connection.execute(
                "INSERT INTO findings(program_id, evidence_id, title, description, "
                "status, confidence, severity, scope_reference, created_at) "
                "VALUES (?, NULL, ?, ?, 'candidate', ?, ?, ?, ?)",
                (
                    pending["program_id"],
                    title or "مرشح محجور",
                    description,
                    pending["confidence"],
                    pending["severity"],
                    scope_reference,
                    utc_now(),
                ),
            )
            finding_id = cursor.lastrowid
            now = utc_now()
            connection.execute(
                "INSERT INTO pending_finding_promotions(pending_finding_id, "
                "final_finding_id, input_sha256, output_sha256, human_approved, "
                "created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (
                    pending_id,
                    finding_id,
                    input_sha256,
                    output_sha256,
                    now,
                ),
            )
            self._log(
                connection,
                "promote",
                "pending_finding",
                pending_id,
                json.dumps(
                    {
                        "final_finding_id": finding_id,
                        "input_sha256": input_sha256,
                        "output_sha256": output_sha256,
                        "human_approved": True,
                        "final_status": "candidate",
                    },
                    sort_keys=True,
                ),
            )
        return {
            "pending_id": pending_id,
            "finding_id": finding_id,
            "status": "candidate",
            "verification_status": "unverified_human_review_required",
            "input_sha256": input_sha256,
            "output_sha256": output_sha256,
            "network_requests_made": 0,
        }

    def add_analysis_artifact(
        self,
        program_id,
        kind,
        source_name,
        source_sha256,
        result,
    ):
        if isinstance(program_id, bool) or not isinstance(program_id, int) or program_id < 1:
            raise ValueError("معرّف البرنامج غير صالح.")
        if kind not in {"javascript", "har"}:
            raise ValueError("نوع تحليل محلي غير مدعوم.")
        if not isinstance(source_name, str) or not source_name.strip():
            raise ValueError("اسم مصدر التحليل مطلوب.")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", str(source_sha256)):
            raise ValueError("بصمة مصدر التحليل غير صالحة.")
        if not isinstance(result, dict):
            raise ValueError("نتيجة التحليل يجب أن تكون object.")
        safe_result = self._sanitize_scan_record(result)
        encoded = json.dumps(safe_result, ensure_ascii=False, sort_keys=True)
        encoded_bytes = encoded.encode("utf-8")
        if len(encoded_bytes) > MAX_ANALYSIS_ARTIFACT_BYTES:
            raise ValueError("نتيجة التحليل تتجاوز الحد الأقصى للحفظ.")
        result_hash = hashlib.sha256(encoded_bytes).hexdigest()
        source_name = self._sanitize_scan_text(Path(source_name).name, 255)
        with self.connect(write=True) as connection:
            if not connection.execute(
                "SELECT 1 FROM programs WHERE id = ?", (program_id,)
            ).fetchone():
                raise ValueError("البرنامج غير موجود.")
            cursor = connection.execute(
                "INSERT INTO analysis_artifacts(program_id, kind, source_name, "
                "source_sha256, result_sha256, result_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    program_id,
                    kind,
                    source_name,
                    source_sha256.lower(),
                    result_hash,
                    encoded,
                    utc_now(),
                ),
            )
            artifact_id = cursor.lastrowid
            self._log(
                connection,
                "analyze",
                "analysis_artifact",
                artifact_id,
                "{}:{}:{}".format(kind, source_sha256.lower(), result_hash),
            )
        return artifact_id

    def analysis_artifacts(self, program_id, kinds=None, limit=100):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1_000:
            raise ValueError("حد قائمة التحليلات المحلية غير صالح.")
        query = "SELECT * FROM analysis_artifacts WHERE program_id = ?"
        values = [program_id]
        if kinds is not None:
            if not isinstance(kinds, (list, tuple, set)) or any(
                item not in {"javascript", "har"} for item in kinds
            ):
                raise ValueError("أنواع التحليل المحلي غير صالحة.")
            kinds = tuple(kinds)
            if not kinds:
                return []
            query += " AND kind IN ({})".format(",".join("?" for _ in kinds))
            values.extend(kinds)
        query += " ORDER BY id DESC LIMIT ?"
        values.append(limit)
        with self.connect() as connection:
            rows = self._rows(connection, query, values)
        for row in rows:
            row["result"] = json.loads(row.pop("result_json"))
        return rows

    def findings(self):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT findings.*, programs.name AS program_name, evidence.sha256 AS evidence_hash "
                "FROM findings JOIN programs ON programs.id = findings.program_id "
                "LEFT JOIN evidence ON evidence.id = findings.evidence_id "
                "ORDER BY findings.id DESC",
            )

    def add_scan_import(
        self,
        program_id,
        source_filename,
        source_format,
        source_sha256,
        size_bytes,
        records,
    ):
        if isinstance(program_id, bool) or not isinstance(program_id, int) or program_id < 1:
            raise ValueError("معرّف البرنامج غير صالح.")
        if not isinstance(source_format, str) or source_format not in {
            "json", "sarif", "csv", "har"
        }:
            raise ValueError("صيغة الاستيراد غير مدعومة.")
        if not isinstance(source_filename, str) or not source_filename.strip():
            raise ValueError("اسم ملف المصدر مطلوب.")
        source_filename = self._sanitize_scan_text(
            Path(source_filename).name,
            255,
        )
        if (
            not isinstance(source_sha256, str)
            or not re.fullmatch(r"[a-fA-F0-9]{64}", source_sha256)
        ):
            raise ValueError("بصمة المصدر SHA-256 غير صالحة.")
        if (
            isinstance(size_bytes, bool)
            or not isinstance(size_bytes, int)
            or not 0 <= size_bytes <= MAX_SCAN_IMPORT_BYTES
        ):
            raise ValueError("حجم ملف الاستيراد غير صالح.")
        if not isinstance(records, list) or len(records) > MAX_SCAN_IMPORT_RECORDS:
            raise ValueError("قائمة السجلات المستوردة غير صالحة.")

        encoded_records = []
        total_bytes = 0
        for record in records:
            if not isinstance(record, dict):
                raise ValueError("كل سجل مستورد يجب أن يكون object.")
            if record.get("status", "candidate") != "candidate":
                raise ValueError("لا يمكن لاستيراد خارجي إنشاء نتيجة مؤكدة.")
            fingerprint = record.get("fingerprint")
            if (
                not isinstance(fingerprint, str)
                or not re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint)
            ):
                raise ValueError("بصمة سجل الاستيراد غير صالحة.")
            safe_record = self._sanitize_scan_record(record)
            encoded = json.dumps(safe_record, ensure_ascii=False, sort_keys=True)
            encoded_size = len(encoded.encode("utf-8"))
            if encoded_size > MAX_SCAN_IMPORT_RECORD_BYTES:
                raise ValueError("سجل مستورد يتجاوز الحد الأقصى للحجم.")
            total_bytes += encoded_size
            if total_bytes > MAX_SCAN_IMPORT_DATA_BYTES:
                raise ValueError("البيانات المستخرجة تتجاوز الحد الأقصى.")
            encoded_records.append((fingerprint, bool(record.get("duplicate")), encoded))

        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO scan_imports(program_id, source_filename, source_format, "
                "source_sha256, size_bytes, records_count, imported_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    program_id,
                    source_filename,
                    source_format,
                    source_sha256.lower(),
                    size_bytes,
                    len(encoded_records),
                    utc_now(),
                ),
            )
            import_id = cursor.lastrowid
            connection.executemany(
                "INSERT INTO scan_import_records(import_id, fingerprint, duplicate, "
                "record_json, created_at) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        import_id,
                        fingerprint.lower(),
                        int(duplicate),
                        encoded,
                        utc_now(),
                    )
                    for fingerprint, duplicate, encoded in encoded_records
                ],
            )
            self._log(
                connection,
                "import",
                "scan_import",
                import_id,
                "{}:{}:{}:{}".format(
                    source_format,
                    source_sha256.lower(),
                    size_bytes,
                    len(encoded_records),
                ),
            )
        return import_id

    @staticmethod
    def _sanitize_scan_text(value, limit):
        text = Database._redact_audit_details(str(value))
        text = re.sub(
            r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            "[REDACTED]",
            text,
        )
        return "".join(character for character in text if character >= " ")[:limit]

    @classmethod
    def _sanitize_scan_record(cls, record):
        sensitive_key = re.compile(
            r"(?i)(?:api.?key|access.?token|client.?secret|secret|password|"
            r"cookie|authorization|private.?key|bearer)"
        )

        def sanitize(value, key="", depth=0):
            if key and sensitive_key.search(key):
                return "[REDACTED]"
            if depth > 8:
                return "[TRUNCATED]"
            if isinstance(value, dict):
                return {
                    cls._sanitize_scan_text(child_key, 128): sanitize(
                        child_value,
                        str(child_key),
                        depth + 1,
                    )
                    for child_key, child_value in list(value.items())[:100]
                }
            if isinstance(value, list):
                return [sanitize(item, depth=depth + 1) for item in value[:100]]
            if isinstance(value, str):
                return cls._sanitize_scan_text(value, 4_000)
            if value is None or isinstance(value, (bool, int, float)):
                return value
            return cls._sanitize_scan_text(value, 4_000)

        return sanitize(record)

    def scan_imports(self, program_id=None, limit=500):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError("حد قائمة الاستيراد غير صالح.")
        query = (
            "SELECT scan_imports.*, programs.name AS program_name "
            "FROM scan_imports JOIN programs ON programs.id = scan_imports.program_id"
        )
        values = ()
        if program_id is not None:
            query += " WHERE scan_imports.program_id = ?"
            values = (program_id,)
        query += " ORDER BY imported_at DESC, scan_imports.id DESC LIMIT ?"
        values += (limit,)
        with self.connect() as connection:
            return self._rows(connection, query, values)

    def scan_import_records(self, program_id=None, limit=5_000):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10_000:
            raise ValueError("حد قائمة سجلات الاستيراد غير صالح.")
        query = (
            "SELECT scan_import_records.id AS record_id, "
            "scan_import_records.import_id, scan_import_records.fingerprint, "
            "scan_import_records.duplicate, scan_import_records.record_json, "
            "scan_imports.program_id, scan_imports.source_format, "
            "scan_imports.source_sha256 FROM scan_import_records "
            "JOIN scan_imports ON scan_imports.id = scan_import_records.import_id"
        )
        values = ()
        if program_id is not None:
            query += " WHERE scan_imports.program_id = ?"
            values = (program_id,)
        query += " ORDER BY scan_import_records.id DESC LIMIT ?"
        values += (limit,)
        with self.connect() as connection:
            rows = self._rows(connection, query, values)
        results = []
        for row in rows:
            record = json.loads(row.pop("record_json"))
            record.update({
                "record_id": row["record_id"],
                "import_id": row["import_id"],
                "source_import_id": row["import_id"],
                "fingerprint": row["fingerprint"],
                "duplicate": bool(row["duplicate"]),
                "program_id": row["program_id"],
                "source_format": row["source_format"],
                "source_sha256": row["source_sha256"],
            })
            results.append(record)
        return results

    def audit_entries(self, limit=500):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            )

    def counts(self):
        tables = (
            "programs",
            "policies",
            "assets",
            "evidence",
            "findings",
            "pending_findings",
            "analysis_artifacts",
        )
        with self.connect() as connection:
            return {
                table: connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
                for table in tables
            }

    def get_setting(self, key, default=None):
        with self.connect() as connection:
            row = connection.execute(
                "SELECT value FROM app_settings WHERE key = ?",
                (str(key),),
            ).fetchone()
        return default if row is None else row["value"]

    def set_setting(self, key, value):
        with self.connect(write=True) as connection:
            connection.execute(
                "INSERT INTO app_settings(key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                "updated_at = excluded.updated_at",
                (str(key), str(value), utc_now()),
            )
            self._log(connection, "set_setting", "app_setting", None, str(key))
        return str(value)

    def add_dataset_upload(
        self,
        repo_id,
        *,
        private,
        revision,
        files,
        dataset_sha256,
        record_count,
        status,
        detail="",
    ):
        if status not in {"uploaded", "refused", "failed"}:
            raise ValueError("حالة الرفع غير صالحة.")
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO dataset_uploads(repo_id, private, revision, files_json, "
                "dataset_sha256, record_count, status, detail, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(repo_id),
                    1 if private else 0,
                    str(revision),
                    json.dumps(list(files), ensure_ascii=False),
                    str(dataset_sha256),
                    int(record_count),
                    status,
                    self._redact_audit_details(str(detail)),
                    utc_now(),
                ),
            )
            upload_id = cursor.lastrowid
            self._log(
                connection,
                "dataset_upload",
                "dataset_upload",
                upload_id,
                json.dumps(
                    {
                        "repo_id": str(repo_id),
                        "private": bool(private),
                        "status": status,
                        "record_count": int(record_count),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
        return upload_id

    def dataset_uploads(self, limit=200):
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM dataset_uploads ORDER BY id DESC LIMIT ?",
                (limit,),
            )

    def checkpoint(self, mode="TRUNCATE"):
        """ينفذ WAL checkpoint صريح ويُعيد نتيجة التنفيذ.

        يُستخدَم عند الإغلاق المنظم للتطبيق لتفريغ ملف ``-wal`` وإزالة
        ``-wal`` و ``-shm`` من مجلد قاعدة البيانات.

        الوسيط ``mode`` مقيّد بالقيم الآمنة المقبولة من SQLite:
        - ``PASSIVE``  : يكتب ما أمكن دون انتظار القارئين.
        - ``FULL``     : ينتظر حتى يكتمل الكتابة ثم يعود.
        - ``RESTART``  : مثل FULL لكن يُعيد تعيين رأس WAL.
        - ``TRUNCATE`` : يكمل الكتابة ثم يُقلّص ملف WAL إلى صفر (الأفضل
                         عند الإغلاق).

        يُعيد قاموساً بـ:
        - ``ok``        : True إذا تم إخلاء كل الصفحات.
        - ``mode``      : الوضع المستخدم.
        - ``busy``      : عدد الصفحات التي لم يتم تفريغها (يجب أن يكون 0).
        - ``checkpointed``: عدد الصفحات التي تم كتابتها من WAL.
        - ``pages``     : العدد الكلي لصفحات WAL.
        - ``message``   : رسالة وصفية.

        **لا يُوقف اتصالات نشطة ولا يتسبب في فقد البيانات؛** إذا كان هناك
        قارئ نشط يحتفظ بلقطة (snapshot)، تعود ``busy > 0`` وتبقى البيانات
        سليمة.
        """
        allowed = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
        mode = mode.upper()
        if mode not in allowed:
            raise ValueError("وضع checkpoint غير مدعوم: {}".format(mode))

        # نتحقق أولاً من وجود ملف WAL؛ إذا لم يوجد فلا داعي للعملية
        wal_path = self.path.with_suffix(".sqlite3-wal")
        if not wal_path.exists():
            return {
                "ok": True,
                "mode": mode,
                "busy": 0,
                "checkpointed": 0,
                "pages": 0,
                "message": "لا يوجد ملف WAL — قاعدة البيانات محدثة بالكامل.",
            }

        try:
            conn = sqlite3.connect(self.path, timeout=5)
            try:
                # wal_checkpoint_v2 يُعيد (return_code, pages_in_wal, pages_checkpointed)
                result = conn.execute(
                    "PRAGMA wal_checkpoint({})".format(mode)
                ).fetchone()
            finally:
                conn.close()
        except sqlite3.OperationalError as error:
            # لا نُفسد البيانات — نُعيد نتيجة تشير للفشل دون إثارة استثناء
            return {
                "ok": False,
                "mode": mode,
                "busy": -1,
                "checkpointed": -1,
                "pages": -1,
                "message": "فشل WAL checkpoint: {}".format(error),
            }

        if result is None:
            return {
                "ok": False,
                "mode": mode,
                "busy": -1,
                "checkpointed": -1,
                "pages": -1,
                "message": "لم تُعِد PRAGMA wal_checkpoint نتيجة.",
            }

        _, pages, checkpointed = result
        # pages == -1 يعني WAL غير مفعّل (journal_mode ليس WAL)
        if pages == -1:
            return {
                "ok": True,
                "mode": mode,
                "busy": 0,
                "checkpointed": 0,
                "pages": 0,
                "message": "قاعدة البيانات لا تستخدم WAL — checkpoint غير مطلوب.",
            }

        busy = max(0, pages - checkpointed)
        ok = busy == 0
        return {
            "ok": ok,
            "mode": mode,
            "busy": busy,
            "checkpointed": checkpointed,
            "pages": pages,
            "message": (
                "WAL checkpoint اكتمل بنجاح."
                if ok
                else "WAL checkpoint: {} صفحة لم تُخلَّص (قارئ نشط محتمل).".format(busy)
            ),
        }

    def close(self):
        """إغلاق منظم: ينفّذ WAL checkpoint ثم يُسجّل في سجل التدقيق.

        آمن للاستدعاء من حدث إغلاق التطبيق (``closeEvent``). لا يُثير استثناء
        عند فشل checkpoint — يسجّل النتيجة فقط.
        """
        result = self.checkpoint(mode="TRUNCATE")
        try:
            with self.connect(write=True) as conn:
                self._log(
                    conn,
                    "shutdown_checkpoint",
                    "database",
                    None,
                    "mode=TRUNCATE ok={} busy={} pages={} checkpointed={}".format(
                        result["ok"],
                        result["busy"],
                        result["pages"],
                        result["checkpointed"],
                    ),
                )
        except Exception:
            # لا نُثير استثناء أثناء الإغلاق
            pass

    def backup(self, destination):
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        # نُجري PASSIVE checkpoint قبل النسخ لتقليل حجم ملف WAL المنسوخ
        # (PASSIVE لأنه لا ينتظر القارئين فلا يُعطّل أي اتصال نشط)
        self.checkpoint(mode="PASSIVE")
        target = sqlite3.connect(destination)
        try:
            with self.connect() as source:
                source.backup(target)
        finally:
            target.close()

    def backup_archive(self, destination):
        destination = Path(destination)
        resolved_destination = destination.resolve()
        if (
            resolved_destination == self.path.resolve()
            or self._is_within(resolved_destination, self.evidence_dir.resolve())
        ):
            raise ValueError("اختر ملفاً خارج قاعدة البيانات ومجلد الأدلة.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as temp_dir:
            snapshot = Path(temp_dir) / self.path.name
            archive_path = Path(temp_dir) / "backup.zip"
            self.backup(snapshot)
            self._verify_database_file(snapshot)
            with closing(sqlite3.connect(snapshot)) as connection:
                evidence_rows = connection.execute(
                    "SELECT id, file_name, stored_path, sha256, size_bytes "
                    "FROM evidence ORDER BY id"
                ).fetchall()
            evidence_entries = []
            with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.write(snapshot, "nubl.sqlite3")
                for evidence_id, file_name, stored_path, expected_hash, expected_size in evidence_rows:
                    archive_name = PurePosixPath(stored_path)
                    if (
                        archive_name.is_absolute()
                        or len(archive_name.parts) != 2
                        or archive_name.parts[0] != "evidence"
                        or "\\" in stored_path
                        or ".." in archive_name.parts
                    ):
                        raise ValueError("مسار دليل غير صالح؛ تعذر إنشاء نسخة احتياطية.")
                    evidence_file = self.resolve_evidence_path(stored_path)
                    self._validate_evidence_file(evidence_file)
                    entry = self._manifest_entry(evidence_file, stored_path)
                    if (
                        entry["sha256"] != expected_hash
                        or entry["size_bytes"] != expected_size
                    ):
                        raise ValueError(
                            "الدليل {} لا يطابق بصمة قاعدة البيانات.".format(evidence_id)
                        )
                    archive.write(
                        evidence_file, stored_path, compress_type=zipfile.ZIP_STORED
                    )
                    evidence_entries.append(
                        {
                            "id": evidence_id,
                            "file_name": file_name,
                            "archive_path": stored_path,
                            "sha256": entry["sha256"],
                            "size_bytes": entry["size_bytes"],
                        }
                    )
                audit = self._audit_result_from_database(snapshot)
                manifest = {
                    "format": "Nubl backup",
                    "format_version": 1,
                    "created_at": utc_now(),
                    "database": self._manifest_entry(snapshot, "nubl.sqlite3"),
                    "evidence": evidence_entries,
                    "audit_chain": audit,
                }
                archive.writestr(
                    "manifest.json",
                    json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2),
                )
            os.replace(archive_path, destination)

    @staticmethod
    def _audit_result_from_database(path):
        with closing(sqlite3.connect(path)) as connection:
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(audit_log)")
            }
            if not {"previous_hash", "entry_hash"}.issubset(columns):
                raise ValueError("قاعدة البيانات لا تحتوي سلسلة تدقيق قابلة للتحقق.")
            rows = connection.execute(
                "SELECT id, action, entity, entity_id, details, created_at, "
                "previous_hash, entry_hash FROM audit_log ORDER BY id"
            ).fetchall()
        previous_hash = GENESIS_HASH
        for row in rows:
            entry = {
                "id": row[0],
                "action": row[1],
                "entity": row[2],
                "entity_id": row[3],
                "details": row[4],
                "created_at": row[5],
            }
            expected_hash = Database._audit_digest(previous_hash, entry)
            if row[6] != previous_hash or row[7] != expected_hash:
                raise ValueError("سلسلة سجل التدقيق داخل قاعدة البيانات غير سليمة.")
            previous_hash = expected_hash
        return {"ok": True, "head": previous_hash, "entries": len(rows)}

    @staticmethod
    def _verify_database_file(path):
        with closing(sqlite3.connect(path)) as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise ValueError("فشل فحص سلامة قاعدة البيانات: {}".format(integrity))
            if connection.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("قاعدة البيانات تحتوي علاقات بمفاتيح أجنبية غير سليمة.")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION:
                raise ValueError("إصدار قاعدة البيانات في النسخة غير مدعوم.")
        Database._audit_result_from_database(path)

    @staticmethod
    def _validate_archive_name(name):
        if not isinstance(name, str):
            raise ValueError("اسم ملف غير صالح داخل النسخة الاحتياطية.")
        path = PurePosixPath(name)
        if (
            not name
            or "\\" in name
            or ":" in name
            or path.is_absolute()
            or any(part in {"", ".", ".."} for part in path.parts)
        ):
            raise ValueError("اسم ملف غير آمن داخل النسخة الاحتياطية.")
        return path

    @staticmethod
    def _hash_stream(source):
        digest = hashlib.sha256()
        size = 0
        while True:
            block = source.read(1024 * 1024)
            if not block:
                break
            size += len(block)
            digest.update(block)
        return digest.hexdigest(), size

    @classmethod
    def _validate_backup_archive(cls, archive_path):
        try:
            archive = zipfile.ZipFile(archive_path, "r")
        except (OSError, zipfile.BadZipFile) as error:
            raise ValueError("ملف النسخة الاحتياطية غير صالح.") from error
        with archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise ValueError("النسخة الاحتياطية تحتوي أسماء مكررة.")
            info_by_name = {}
            total_size = 0
            for info in infos:
                cls._validate_archive_name(info.filename)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode) or info.flag_bits & 0x1:
                    raise ValueError("النسخة الاحتياطية تحتوي ملفاً غير مسموح.")
                total_size += info.file_size
                if total_size > 2 * 1024 * 1024 * 1024:
                    raise ValueError("حجم النسخة الاحتياطية يتجاوز الحد المسموح.")
                info_by_name[info.filename] = info
            if "manifest.json" not in info_by_name:
                raise ValueError("بيان النسخة الاحتياطية مفقود.")
            if info_by_name["manifest.json"].file_size > 5 * 1024 * 1024:
                raise ValueError("بيان النسخة الاحتياطية كبير بشكل غير متوقع.")
            try:
                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ValueError("بيان النسخة الاحتياطية غير قابل للقراءة.") from error
            if not isinstance(manifest, dict):
                raise ValueError("بيان النسخة الاحتياطية غير صالح.")
            if (
                manifest.get("format") != "Nubl backup"
                or manifest.get("format_version") != 1
            ):
                raise ValueError("صيغة النسخة الاحتياطية غير مدعومة.")
            database = manifest.get("database", {})
            if not isinstance(database, dict):
                raise ValueError("بيان قاعدة البيانات غير صالح.")
            if database.get("archive_path") != "nubl.sqlite3":
                raise ValueError("مسار قاعدة البيانات في البيان غير صالح.")
            evidence = manifest.get("evidence")
            if not isinstance(evidence, list) or not all(
                isinstance(item, dict) for item in evidence
            ):
                raise ValueError("قائمة الأدلة في البيان غير صالحة.")
            expected = {"manifest.json", "nubl.sqlite3"}
            for item in evidence:
                name = item.get("archive_path")
                path = cls._validate_archive_name(name)
                if len(path.parts) != 2 or path.parts[0] != "evidence":
                    raise ValueError("مسار دليل غير صالح داخل البيان.")
                if (
                    not isinstance(item.get("id"), int)
                    or not isinstance(item.get("file_name"), str)
                    or not isinstance(item.get("sha256"), str)
                    or len(item["sha256"]) != 64
                    or not isinstance(item.get("size_bytes"), int)
                    or item["size_bytes"] < 1
                ):
                    raise ValueError("بيانات دليل غير صالحة في البيان.")
                expected.add(name)
            if (
                not isinstance(database.get("sha256"), str)
                or len(database["sha256"]) != 64
                or not isinstance(database.get("size_bytes"), int)
                or database["size_bytes"] < 1
            ):
                raise ValueError("بصمة أو حجم قاعدة البيانات في البيان غير صالح.")
            if set(names) != expected:
                raise ValueError("محتويات الأرشيف لا تطابق البيان.")
            for item in [database] + evidence:
                name = item.get("archive_path")
                cls._validate_archive_name(name)
                info = info_by_name.get(name)
                if info is None:
                    raise ValueError("ملف مذكور في البيان غير موجود.")
                if info.file_size != item.get("size_bytes"):
                    raise ValueError("حجم ملف داخل النسخة لا يطابق البيان.")
                with archive.open(info, "r") as source:
                    digest, size = cls._hash_stream(source)
                if size != item.get("size_bytes") or digest != item.get("sha256"):
                    raise ValueError("فشل التحقق من بصمة ملف داخل النسخة.")
            with tempfile.TemporaryDirectory() as temp_dir:
                database_temp = Path(temp_dir) / "nubl.sqlite3"
                with archive.open("nubl.sqlite3", "r") as source:
                    with database_temp.open("wb") as target:
                        shutil.copyfileobj(source, target, 1024 * 1024)
                cls._verify_database_file(database_temp)
                with closing(sqlite3.connect(database_temp)) as connection:
                    database_evidence = connection.execute(
                        "SELECT id, file_name, stored_path, sha256, size_bytes "
                        "FROM evidence ORDER BY id"
                    ).fetchall()
                manifest_evidence = sorted(
                    (
                        item.get("id"),
                        item.get("file_name"),
                        item.get("archive_path"),
                        item.get("sha256"),
                        item.get("size_bytes"),
                    )
                    for item in evidence
                )
                if manifest_evidence != sorted(database_evidence):
                    raise ValueError("قائمة الأدلة لا تطابق قاعدة البيانات.")
            for item in evidence:
                suffix = Path(item["archive_path"]).suffix.lower()
                if suffix not in ALLOWED_EVIDENCE_SUFFIXES:
                    raise ValueError("النسخة تحتوي امتداد دليل غير مسموح.")
                with archive.open(item["archive_path"], "r") as source:
                    header = source.read(8)
                if suffix == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
                    raise ValueError("صيغة دليل PNG لا تطابق محتواه.")
                if suffix in {".jpg", ".jpeg"} and not header.startswith(b"\xff\xd8\xff"):
                    raise ValueError("صيغة دليل JPEG لا تطابق محتواه.")
                if suffix == ".pdf" and not header.startswith(b"%PDF-"):
                    raise ValueError("صيغة دليل PDF لا تطابق محتواه.")
                if suffix == ".txt":
                    decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
                    try:
                        with archive.open(item["archive_path"], "r") as source:
                            while True:
                                block = source.read(64 * 1024)
                                if not block:
                                    break
                                if b"\x00" in block:
                                    raise ValueError(
                                        "ملف نصي في النسخة يحتوي بيانات ثنائية."
                                    )
                                decoder.decode(block)
                            decoder.decode(b"", final=True)
                    except UnicodeDecodeError as error:
                        raise ValueError(
                            "ملف نصي في النسخة ليس بترميز UTF-8 صالح."
                        ) from error
            return manifest

    @classmethod
    def verify_backup(cls, archive_path):
        manifest = cls._validate_backup_archive(archive_path)
        return {
            "ok": True,
            "database": manifest["database"]["sha256"],
            "evidence_count": len(manifest["evidence"]),
            "message": "النسخة الاحتياطية سليمة.",
        }

    @classmethod
    def restore_archive(cls, archive_path, destination):
        manifest = cls._validate_backup_archive(archive_path)
        destination = Path(destination)
        if destination.exists():
            raise ValueError("مجلد الاستعادة موجود بالفعل؛ اختر مجلداً جديداً.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as temp_dir:
            staging = Path(temp_dir) / "restored"
            (staging / "evidence").mkdir(parents=True)
            with zipfile.ZipFile(archive_path, "r") as archive:
                for name in ["nubl.sqlite3"] + [
                    item["archive_path"] for item in manifest["evidence"]
                ]:
                    target = staging.joinpath(*PurePosixPath(name).parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(name, "r") as source, target.open("xb") as output:
                        shutil.copyfileobj(source, output, 1024 * 1024)
                    expected = (
                        manifest["database"]
                        if name == "nubl.sqlite3"
                        else next(
                            item for item in manifest["evidence"]
                            if item["archive_path"] == name
                        )
                    )
                    actual = cls._manifest_entry(target, name)
                    if (
                        actual["sha256"] != expected["sha256"]
                        or actual["size_bytes"] != expected["size_bytes"]
                    ):
                        raise ValueError("تغير ملف داخل النسخة أثناء الاستعادة.")
            restored_db = cls(staging / "nubl.sqlite3")
            if not all(item["ok"] for item in restored_db.verify_evidence()):
                raise ValueError("استعادة الأدلة لم تجتز فحص SHA-256.")
            staging.replace(destination)
        return destination / "nubl.sqlite3"

    # ------------------------------------------------------------------
    # دوال الوصول للجداول الجديدة (v13–v17)
    # ------------------------------------------------------------------

    def add_evidence_snapshot(self, program_id, source_kind, source_hash,
                              record_count, manifest_sha256):
        """يُضيف لقطة أدلة (append-only)."""
        if isinstance(program_id, bool) or not isinstance(program_id, int) or program_id < 1:
            raise ValueError("معرّف البرنامج غير صالح.")
        allowed_kinds = {"scan_import", "analysis", "manual", "har", "javascript"}
        if source_kind not in allowed_kinds:
            raise ValueError("نوع المصدر غير مدعوم.")
        if not re.fullmatch(r"[a-f0-9]{64}", str(source_hash)):
            raise ValueError("بصمة المصدر غير صالحة.")
        if not re.fullmatch(r"[a-f0-9]{64}", str(manifest_sha256)):
            raise ValueError("بصمة البيان غير صالحة.")
        if isinstance(record_count, bool) or not isinstance(record_count, int) or record_count < 0:
            raise ValueError("عدد السجلات غير صالح.")
        now = utc_now()
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO evidence_snapshots(program_id, captured_at, source_kind, "
                "source_hash, record_count, manifest_sha256) VALUES (?, ?, ?, ?, ?, ?)",
                (program_id, now, source_kind, source_hash, record_count, manifest_sha256),
            )
            snapshot_id = cursor.lastrowid
            self._log(
                connection, "snapshot", "evidence_snapshot", snapshot_id,
                "{}:{}".format(source_kind, source_hash[:12]),
            )
        return snapshot_id

    def evidence_snapshots(self, program_id=None, limit=200):
        """يُعيد قائمة اللقطات مرتبة حسب التاريخ."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError("حد قائمة اللقطات غير صالح.")
        query = "SELECT * FROM evidence_snapshots"
        values = ()
        if program_id is not None:
            query += " WHERE program_id = ?"
            values = (program_id,)
        query += " ORDER BY id DESC LIMIT ?"
        values += (limit,)
        with self.connect() as connection:
            return self._rows(connection, query, values)

    def add_sourcemap_file(self, evidence_id, source_name, source_path, sha256,
                           size_bytes, has_secrets=False, has_internal_refs=False,
                           snapshot_id=None):
        """يُسجّل ملف مصدر مُستخرج من Source Map (append-only)."""
        if isinstance(evidence_id, bool) or not isinstance(evidence_id, int) or evidence_id < 1:
            raise ValueError("معرّف الدليل غير صالح.")
        if not isinstance(source_name, str) or not source_name.strip():
            raise ValueError("اسم ملف المصدر مطلوب.")
        if not isinstance(source_path, str) or not source_path.strip():
            raise ValueError("مسار ملف المصدر مطلوب.")
        if not re.fullmatch(r"[a-f0-9]{64}", str(sha256)):
            raise ValueError("بصمة ملف المصدر غير صالحة.")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            raise ValueError("حجم ملف المصدر غير صالح.")
        # حماية من Path Traversal
        normalized = source_path.replace("\\", "/")
        if ".." in normalized.split("/") or normalized.startswith("/"):
            raise ValueError("مسار ملف المصدر غير آمن.")
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO sourcemap_files(evidence_id, snapshot_id, source_name, "
                "source_path, sha256, size_bytes, has_secrets, has_internal_refs, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id, snapshot_id,
                    self._sanitize_scan_text(source_name, 512),
                    self._sanitize_scan_text(source_path, 1024),
                    sha256.lower(), size_bytes,
                    1 if has_secrets else 0,
                    1 if has_internal_refs else 0,
                    utc_now(),
                ),
            )
            file_id = cursor.lastrowid
            self._log(
                connection, "register", "sourcemap_file", file_id,
                "{}:{}".format(sha256[:12], source_name[:64]),
            )
        return file_id

    def sourcemap_files(self, evidence_id=None, limit=500):
        """يُعيد ملفات Source Map المسجلة."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError("حد قائمة ملفات المصدر غير صالح.")
        query = "SELECT * FROM sourcemap_files"
        values = ()
        if evidence_id is not None:
            query += " WHERE evidence_id = ?"
            values = (evidence_id,)
        query += " ORDER BY id DESC LIMIT ?"
        values += (limit,)
        with self.connect() as connection:
            return self._rows(connection, query, values)

    def reason_weights(self):
        """يُعيد أوزان أسباب الثقة الحالية."""
        with self.connect() as connection:
            rows = self._rows(connection, "SELECT * FROM reason_weights ORDER BY taxonomy")
        return {row["taxonomy"]: row["weight"] for row in rows}

    def set_reason_weight(self, taxonomy, weight):
        """يُعدّل وزن سبب الثقة."""
        allowed = {
            "rule_match", "control_diff", "entropy", "provenance",
            "policy_check", "reviewer_note", "verifier_confirmed", "verifier_rejected",
        }
        if taxonomy not in allowed:
            raise ValueError("taxonomy غير مدعوم: {}".format(taxonomy))
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise ValueError("الوزن يجب أن يكون رقماً.")
        weight = float(weight)
        if not -1.0 <= weight <= 1.0:
            raise ValueError("الوزن يجب أن يكون بين -1.0 و1.0.")
        now = utc_now()
        with self.connect(write=True) as connection:
            connection.execute(
                "UPDATE reason_weights SET weight = ?, updated_at = ? WHERE taxonomy = ?",
                (weight, now, taxonomy),
            )
            self._log(
                connection, "update_weight", "reason_weight", None,
                "{}={}".format(taxonomy, weight),
            )
        return {"taxonomy": taxonomy, "weight": weight}

    def add_behavior_fingerprint(self, snapshot_id, program_id, endpoint_identity,
                                  status_class, security_headers_present,
                                  auth_state, size_bucket, content_type_family,
                                  debug_patterns_present, raw_meta=None):
        """يُضيف بصمة سلوك أمني لنقطة نهاية (append-only)."""
        allowed_auth = {"public", "auth_required", "unknown"}
        allowed_size = {"<1KB", "1-10KB", "10-100KB", ">100KB", "unknown"}
        allowed_ct = {"json", "html", "xml", "text", "binary", "other"}
        if auth_state not in allowed_auth:
            raise ValueError("auth_state غير صالح.")
        if size_bucket not in allowed_size:
            raise ValueError("size_bucket غير صالح.")
        if content_type_family not in allowed_ct:
            raise ValueError("content_type_family غير صالح.")
        if not isinstance(security_headers_present, (list, tuple)):
            raise ValueError("security_headers_present يجب أن تكون قائمة.")
        now = utc_now()
        with self.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO behavior_fingerprints(snapshot_id, program_id, "
                "endpoint_identity, status_class, security_headers_present, "
                "auth_state, size_bucket, content_type_family, "
                "debug_patterns_present, raw_meta_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    snapshot_id, program_id,
                    self._sanitize_scan_text(str(endpoint_identity), 512),
                    self._sanitize_scan_text(str(status_class), 32),
                    json.dumps(sorted(str(h) for h in security_headers_present),
                               ensure_ascii=False),
                    auth_state, size_bucket, content_type_family,
                    1 if debug_patterns_present else 0,
                    json.dumps(raw_meta or {}, ensure_ascii=False),
                    now,
                ),
            )
            fp_id = cursor.lastrowid
            self._log(
                connection, "fingerprint", "behavior_fingerprint", fp_id,
                "{}:{}".format(endpoint_identity[:48], auth_state),
            )
        return fp_id

    def behavior_fingerprints(self, program_id=None, snapshot_id=None, limit=1000):
        """يُعيد بصمات السلوك مرتبة."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000:
            raise ValueError("حد قائمة البصمات غير صالح.")
        conditions = []
        values = []
        if program_id is not None:
            conditions.append("program_id = ?")
            values.append(program_id)
        if snapshot_id is not None:
            conditions.append("snapshot_id = ?")
            values.append(snapshot_id)
        query = "SELECT * FROM behavior_fingerprints"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY id DESC LIMIT ?"
        values.append(limit)
        with self.connect() as connection:
            rows = self._rows(connection, query, tuple(values))
        for row in rows:
            row["security_headers_present"] = json.loads(
                row["security_headers_present"]
            )
            row["raw_meta"] = json.loads(row.pop("raw_meta_json"))
        return rows

    def update_pending_finding_reasons(self, pending_id, reasons):
        """يُضيف أسباباً جديدة لنتيجة محجورة (append-only لكل سبب).

        الأسباب السابقة لا تُحذف — كل إضافة تُنشئ سجلات جديدة.
        """
        if isinstance(pending_id, bool) or not isinstance(pending_id, int) or pending_id < 1:
            raise ValueError("معرّف النتيجة المحجورة غير صالح.")
        if not isinstance(reasons, list):
            raise ValueError("الأسباب يجب أن تكون قائمة.")
        allowed_taxonomies = {
            "rule_match", "control_diff", "entropy", "provenance",
            "policy_check", "reviewer_note", "verifier_confirmed", "verifier_rejected",
        }
        for reason in reasons:
            if not isinstance(reason, dict):
                raise ValueError("كل سبب يجب أن يكون dict.")
            if reason.get("taxonomy") not in allowed_taxonomies:
                raise ValueError("taxonomy غير مدعوم: {}".format(reason.get("taxonomy")))
            if not isinstance(reason.get("text"), str) or not reason["text"].strip():
                raise ValueError("نص السبب مطلوب.")
            w = reason.get("weight")
            if w is not None:
                if isinstance(w, bool) or not isinstance(w, (int, float)):
                    raise ValueError("وزن السبب يجب أن يكون رقماً.")
        with self.connect(write=True) as connection:
            if not connection.execute(
                "SELECT 1 FROM pending_findings WHERE id = ?", (pending_id,)
            ).fetchone():
                raise ValueError("النتيجة المحجورة غير موجودة.")
            now = utc_now()
            for reason in reasons:
                w = reason.get("weight")
                connection.execute(
                    "INSERT INTO pending_finding_reasons"
                    "(pending_finding_id, taxonomy, text, weight, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        pending_id,
                        reason["taxonomy"],
                        reason["text"].strip()[:1000],
                        float(w) if w is not None else None,
                        now,
                    ),
                )
            self._log(
                connection, "add_reasons", "pending_finding", pending_id,
                "added {} reason(s)".format(len(reasons)),
            )
        return self.pending_finding_reasons(pending_id)

    def pending_finding_reasons(self, pending_id, limit=200):
        """يُعيد أسباب الثقة لنتيجة محجورة."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError("حد قائمة الأسباب غير صالح.")
        with self.connect() as connection:
            return self._rows(
                connection,
                "SELECT * FROM pending_finding_reasons "
                "WHERE pending_finding_id = ? ORDER BY id",
                (pending_id,),
            )

    def report(self, program_id):
        with self.connect() as connection:
            program = connection.execute(
                "SELECT * FROM programs WHERE id = ?", (program_id,)
            ).fetchone()
        if program is None:
            raise ValueError("البرنامج غير موجود.")
        policies = self.policies(program_id)
        scopes = [item for item in self.assets() if item["program_id"] == program_id]
        evidence = [item for item in self.evidence() if item["program_id"] == program_id]
        findings = [item for item in self.findings() if item["program_id"] == program_id]
        lines = [
            "# تقرير برنامج: {}".format(program["name"]),
            "",
            "- المنصة: {}".format(program["platform"] or "غير محددة"),
            "- رابط السياسة: {}".format(program["policy_url"] or "غير محدد"),
            "- تاريخ التصدير UTC: {}".format(utc_now()),
            "",
            "## سجل النطاق",
        ]
        lines.extend(
            "- `{}` — {} ({})".format(item["value"], item["status"], item["kind"])
            for item in scopes
        )
        if not scopes:
            lines.append("- لا توجد أصول مسجلة.")
        lines.extend(["", "## نسخ السياسات"])
        lines.extend(
            "- {} — SHA-256 `{}` — {}".format(
                item["captured_at"], item["sha256"], item["source_url"] or "مصدر غير محدد"
            )
            for item in policies
        )
        if not policies:
            lines.append("- لا توجد نسخ محفوظة.")
        lines.extend(["", "## الأدلة"])
        lines.extend(
            "- {} — {} — SHA-256 `{}`".format(
                item["file_name"], item["created_at"], item["sha256"]
            )
            for item in evidence
        )
        if not evidence:
            lines.append("- لا توجد أدلة.")
        lines.extend(["", "## النتائج المدخلة يدوياً"])
        lines.extend(
            "- **{}** — {} — الثقة: {} — {}".format(
                item["title"], item["status"], item["confidence"], item["description"]
            )
            for item in findings
        )
        if not findings:
            lines.append("- لا توجد نتائج.")
        lines.extend(
            [
                "",
                "> هذا التقرير يلخص السجلات المحلية ولا يثبت صحة النتائج أو وجود تصريح.",
            ]
        )
        return "\n".join(lines)
