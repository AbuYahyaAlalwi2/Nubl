import hashlib
import json
import re

from core.integrations.repository import utc_now
from core.opportunities.constitution import (
    DEFAULT_PROFILE_ID,
    default_profile,
    validate_profile,
)
from storage import Database

_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


class OpportunityRepository:
    def __init__(self, database):
        self.db = database

    def ensure_default_profile(self):
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT profile_id FROM opportunity_profiles WHERE profile_id=?",
                (DEFAULT_PROFILE_ID,),
            ).fetchone()
            if row:
                return
            config = default_profile()
            encoded = _json(config)
            now = utc_now()
            connection.execute(
                "INSERT INTO opportunity_profiles("
                "profile_id, name, active_version, is_active, created_at, updated_at) "
                "VALUES (?, ?, 1, 1, ?, ?)",
                (DEFAULT_PROFILE_ID, config["name"], now, now),
            )
            connection.execute(
                "INSERT INTO opportunity_profile_versions("
                "profile_id, version, config_json, config_sha256, created_at, created_by) "
                "VALUES (?, 1, ?, ?, ?, 'system')",
                (DEFAULT_PROFILE_ID, encoded, _sha256(encoded), now),
            )
            Database._log(
                connection,
                "opportunity_profile_created",
                "opportunity_profile",
                None,
                DEFAULT_PROFILE_ID,
            )

    def profiles(self):
        self.ensure_default_profile()
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT p.profile_id, p.name, p.active_version, p.is_active, "
                "p.created_at, p.updated_at, v.config_json, v.config_sha256 "
                "FROM opportunity_profiles p JOIN opportunity_profile_versions v "
                "ON v.profile_id=p.profile_id AND v.version=p.active_version "
                "ORDER BY p.is_active DESC, p.name COLLATE NOCASE"
            ).fetchall()
        return [
            {
                **dict(row),
                "config": json.loads(row["config_json"]),
            }
            for row in rows
        ]

    def active_profile(self):
        profiles = self.profiles()
        active = next((row for row in profiles if row["is_active"]), profiles[0])
        return self.profile(active["profile_id"])

    def save_profile(self, profile_id, config, *, activate=True, created_by="user"):
        config = validate_profile(config)
        self.ensure_default_profile()
        profile_id = str(profile_id or "").strip().lower()
        if not _PROFILE_ID.fullmatch(profile_id):
            raise ValueError("معرّف ملف الدستور غير صالح.")
        encoded = _json(config)
        digest = _sha256(encoded)
        now = utc_now()
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT profile_id FROM opportunity_profiles WHERE profile_id=?",
                (profile_id,),
            ).fetchone()
            if row is None:
                version = 1
                connection.execute(
                    "INSERT INTO opportunity_profiles("
                    "profile_id, name, active_version, is_active, created_at, updated_at) "
                    "VALUES (?, ?, ?, 0, ?, ?)",
                    (profile_id, config["name"], version, now, now),
                )
            else:
                version = connection.execute(
                    "SELECT COALESCE(MAX(version), 0) + 1 AS next_version "
                    "FROM opportunity_profile_versions WHERE profile_id=?",
                    (profile_id,),
                ).fetchone()["next_version"]
            connection.execute(
                "INSERT INTO opportunity_profile_versions("
                "profile_id, version, config_json, config_sha256, created_at, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (profile_id, version, encoded, digest, now, created_by[:80]),
            )
            connection.execute(
                "UPDATE opportunity_profiles SET name=?, active_version=?, updated_at=? "
                "WHERE profile_id=?",
                (config["name"], version, now, profile_id),
            )
            if activate:
                connection.execute(
                    "UPDATE opportunity_profiles SET is_active=0 WHERE is_active=1"
                )
                connection.execute(
                    "UPDATE opportunity_profiles SET is_active=1 WHERE profile_id=?",
                    (profile_id,),
                )
            Database._log(
                connection,
                "opportunity_profile_version_created",
                "opportunity_profile",
                None,
                f"{profile_id}:v{version}:{digest}",
            )
        return self.profile(profile_id)

    def profile(self, profile_id, version=None):
        self.ensure_default_profile()
        with self.db.connect() as connection:
            if version is None:
                row = connection.execute(
                    "SELECT p.profile_id, p.name, p.active_version AS version, "
                    "p.is_active, v.config_json, v.config_sha256 "
                    "FROM opportunity_profiles p JOIN opportunity_profile_versions v "
                    "ON v.profile_id=p.profile_id AND v.version=p.active_version "
                    "WHERE p.profile_id=?",
                    (profile_id,),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT p.profile_id, p.name, v.version, p.is_active, "
                    "v.config_json, v.config_sha256 "
                    "FROM opportunity_profiles p JOIN opportunity_profile_versions v "
                    "ON v.profile_id=p.profile_id WHERE p.profile_id=? AND v.version=?",
                    (profile_id, int(version)),
                ).fetchone()
        if not row:
            return None
        result = dict(row)
        result["config"] = json.loads(result.pop("config_json"))
        return result

    def restore_profile(self, profile_id, version, *, created_by="user"):
        previous = self.profile(profile_id, version)
        if previous is None:
            raise ValueError("إصدار ملف الدستور غير موجود.")
        return self.save_profile(
            profile_id,
            previous["config"],
            activate=True,
            created_by=created_by,
        )

    def activate_profile(self, profile_id):
        self.ensure_default_profile()
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT profile_id FROM opportunity_profiles WHERE profile_id=?",
                (profile_id,),
            ).fetchone()
            if row is None:
                raise ValueError("ملف دستور الفرص غير موجود.")
            connection.execute(
                "UPDATE opportunity_profiles SET is_active=0 WHERE is_active=1"
            )
            connection.execute(
                "UPDATE opportunity_profiles SET is_active=1 WHERE profile_id=?",
                (profile_id,),
            )
            Database._log(
                connection,
                "opportunity_profile_activated",
                "opportunity_profile",
                None,
                profile_id,
            )
        return self.profile(profile_id)

    def profile_versions(self, profile_id):
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT version, config_json, config_sha256, created_at, created_by "
                "FROM opportunity_profile_versions WHERE profile_id=? ORDER BY version",
                (profile_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["config"] = json.loads(item.pop("config_json"))
            result.append(item)
        return result

    def save_candidate(
        self, integration_id, summary, provenance, *, access_status="available"
    ):
        if access_status not in {"available", "unavailable", "unknown"}:
            raise ValueError("حالة إتاحة البرنامج غير صالحة.")
        external_id = str(summary.get("external_program_id", "")).strip()
        name = str(summary.get("name", "")).strip()
        if not external_id or not name:
            raise ValueError("بيانات البرنامج المصدر غير مكتملة.")
        payload = {
            "integration_id": integration_id,
            "external_program_id": external_id,
            "source_record_id": str(summary.get("source_record_id") or external_id),
            "handle": str(summary.get("handle") or ""),
            "name": name,
            "program_url": str(summary.get("program_url") or ""),
            "access_status": access_status,
            "summary": summary,
            "provenance": provenance,
        }
        snapshot_hash = _sha256(_json(payload))
        now = utc_now()
        with self.db.connect(write=True) as connection:
            connection.execute(
                "INSERT INTO opportunity_candidates("
                "integration_id, external_program_id, source_record_id, handle, name, "
                "program_url, access_status, summary_json, provenance_json, snapshot_sha256, "
                "first_seen_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(integration_id, external_program_id) DO UPDATE SET "
                "source_record_id=excluded.source_record_id, handle=excluded.handle, "
                "name=excluded.name, program_url=excluded.program_url, "
                "access_status=excluded.access_status, "
                "summary_json=excluded.summary_json, provenance_json=excluded.provenance_json, "
                "snapshot_sha256=excluded.snapshot_sha256, last_seen_at=excluded.last_seen_at",
                (
                    integration_id,
                    external_id,
                    payload["source_record_id"],
                    payload["handle"],
                    name,
                    payload["program_url"],
                    access_status,
                    _json(summary),
                    _json(provenance),
                    snapshot_hash,
                    now,
                    now,
                ),
            )
            row = connection.execute(
                "SELECT * FROM opportunity_candidates WHERE integration_id=? "
                "AND external_program_id=?",
                (integration_id, external_id),
            ).fetchone()
        return _candidate_dict(row)

    def mark_unseen_candidates_unavailable(self, integration_id, seen_ids):
        seen_ids = {str(item) for item in seen_ids}
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE opportunity_candidates SET access_status='unavailable' "
                "WHERE integration_id=?",
                (integration_id,),
            )
            connection.executemany(
                "UPDATE opportunity_candidates SET access_status='available' "
                "WHERE integration_id=? AND external_program_id=?",
                ((integration_id, external_id) for external_id in seen_ids),
            )

    def candidates(self, integration_id=None):
        query = "SELECT * FROM opportunity_candidates"
        values = ()
        if integration_id:
            query += " WHERE integration_id=?"
            values = (integration_id,)
        query += " ORDER BY name COLLATE NOCASE, integration_id"
        with self.db.connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [_candidate_dict(row) for row in rows]

    def save_assessment(self, candidate_id, profile_id, profile_version, assessment):
        candidate = None
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT snapshot_sha256 FROM opportunity_candidates WHERE id=?",
                (candidate_id,),
            ).fetchone()
            if row is None:
                raise ValueError("فرصة البرنامج غير موجودة.")
            candidate = row["snapshot_sha256"]
            connection.execute(
                "INSERT OR IGNORE INTO opportunity_assessments("
                "candidate_id, profile_id, profile_version, candidate_sha256, "
                "assessment_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    candidate_id,
                    profile_id,
                    int(profile_version),
                    candidate,
                    _json(assessment),
                    utc_now(),
                ),
            )
        return assessment


def _candidate_dict(row):
    item = dict(row)
    item["summary"] = json.loads(item.pop("summary_json"))
    item["provenance"] = json.loads(item.pop("provenance_json"))
    return item


def _json(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _sha256(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
