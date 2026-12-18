import hashlib
import json

from core.integrations.scope import scope_targets_overlap
from storage import Database, utc_now

_REVIEW_FIELDS = (
    "in_scope_assets",
    "out_of_scope_assets",
    "scope_exclusions",
    "unsupported_assets",
    "unknown_scope_assets",
    "unclassified_assets",
    "scope_coverage",
    "scope_type",
    "scope_status",
    "access_status",
    "policy",
    "restrictions",
    "reward_information",
)


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _asset_identifier(item):
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        return str(item.get("asset_identifier") or "").strip()
    return ""


def _record_identifier(item):
    return _json(item)


class IntegrationRepository:
    def __init__(self, database):
        self.db = database

    def connection_summaries(self, integration_ids):
        summaries = []
        with self.db.connect() as connection:
            for integration_id in integration_ids:
                row = connection.execute(
                    "SELECT status, last_test_at, last_sync_at, last_error_code, "
                    "(SELECT COUNT(*) FROM integration_programs "
                    "WHERE integration_id=?) AS program_count "
                    "FROM integration_connections WHERE integration_id=?",
                    (integration_id, integration_id),
                ).fetchone()
                latest_error = None
                if row is None:
                    latest_error = connection.execute(
                        "SELECT error_code FROM integration_errors "
                        "WHERE integration_id=? ORDER BY id DESC LIMIT 1",
                        (integration_id,),
                    ).fetchone()
                if row:
                    status = row["status"]
                    last_test_at = row["last_test_at"]
                    last_sync_at = row["last_sync_at"]
                    last_error_code = row["last_error_code"]
                    program_count = row["program_count"]
                elif latest_error:
                    status = "error"
                    last_test_at = ""
                    last_sync_at = ""
                    last_error_code = latest_error["error_code"]
                    program_count = 0
                else:
                    status = "disconnected"
                    last_test_at = ""
                    last_sync_at = ""
                    last_error_code = ""
                    program_count = 0
                summaries.append(
                    {
                        "integration_id": integration_id,
                        "status": status,
                        "last_test_at": last_test_at,
                        "last_sync_at": last_sync_at,
                        "last_error_code": last_error_code,
                        "program_count": program_count,
                    }
                )
        return summaries

    def connection(self, integration_id):
        with self.db.connect() as connection:
            row = connection.execute(
                "SELECT * FROM integration_connections WHERE integration_id=?",
                (integration_id,),
            ).fetchone()
        return dict(row) if row else None

    def save_connection(self, integration_id, category, username):
        now = utc_now()
        with self.db.connect(write=True) as connection:
            existing = connection.execute(
                "SELECT created_at FROM integration_connections WHERE integration_id=?",
                (integration_id,),
            ).fetchone()
            created_at = existing["created_at"] if existing else now
            connection.execute(
                "INSERT INTO integration_connections("
                "integration_id, category, status, username, created_at, updated_at, "
                "last_test_at, "
                "last_error_code, last_error) "
                "VALUES (?, ?, 'connected', ?, ?, ?, ?, '', '') "
                "ON CONFLICT(integration_id) DO UPDATE SET category=excluded.category, "
                "status='connected', username=excluded.username, updated_at=excluded.updated_at, "
                "last_test_at=excluded.last_test_at, last_error_code='', last_error=''",
                (integration_id, category, username, created_at, now, now),
            )
            Database._log(
                connection,
                "integration_connected",
                "integration",
                integration_id,
                "Read-only connection configured.",
            )

    def set_test_result(self, integration_id, success, error_code="", message=""):
        now = utc_now()
        status = "connected" if success else "error"
        safe_message = message[:500] if not success else ""
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE integration_connections SET status=?, last_test_at=?, "
                "updated_at=?, last_error_code=?, last_error=? WHERE integration_id=?",
                (status, now, now, error_code, safe_message, integration_id),
            )
            Database._log(
                connection,
                "integration_test_succeeded" if success else "integration_test_failed",
                "integration",
                integration_id,
                error_code or "Connection test passed.",
            )

    def set_sync_result(self, integration_id, success, error_code="", message=""):
        now = utc_now()
        status = "connected" if success else "error"
        safe_message = str(message or "")[:500]
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE integration_connections SET status=?, last_sync_at=?, "
                "updated_at=?, last_error_code=?, last_error=? WHERE integration_id=?",
                (
                    status,
                    now,
                    now,
                    "" if success else str(error_code)[:80],
                    "" if success else safe_message,
                    integration_id,
                ),
            )
            Database._log(
                connection,
                "integration_sync_succeeded" if success else "integration_sync_failed",
                "integration",
                integration_id,
                "Read-only program synchronization completed."
                if success
                else f"{str(error_code)[:80]}: {safe_message}",
            )

    def record_notice(self, integration_id, code, message):
        safe_message = str(message or "Integration notice.")[:500]
        with self.db.connect(write=True) as connection:
            connection.execute(
                "INSERT INTO integration_errors(integration_id, error_code, message, created_at) "
                "VALUES (?, ?, ?, ?)",
                (integration_id, str(code)[:80], safe_message, utc_now()),
            )
            connection.execute(
                "DELETE FROM integration_errors WHERE integration_id=? AND id NOT IN "
                "(SELECT id FROM integration_errors WHERE integration_id=? "
                "ORDER BY id DESC LIMIT 200)",
                (integration_id, integration_id),
            )
            Database._log(
                connection,
                "integration_notice",
                "integration",
                integration_id,
                f"{str(code)[:80]}: {safe_message}",
            )

    def disconnect(self, integration_id):
        now = utc_now()
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE integration_connections SET status='disconnected', username='', "
                "updated_at=?, last_error_code='', last_error='' WHERE integration_id=?",
                (now, integration_id),
            )
            programs = connection.execute(
                "SELECT p.*, v.content_json FROM integration_programs p "
                "LEFT JOIN integration_program_versions v "
                "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                "WHERE p.integration_id=? AND p.access_status='available'",
                (integration_id,),
            ).fetchall()
            for program in programs:
                self._invalidate_program_access(
                    connection, program, "integration_disconnected"
                )
            Database._log(
                connection,
                "integration_disconnected",
                "integration",
                integration_id,
                "Credential removed from the operating-system credential store.",
            )

    def invalidate_cached_access(self, integration_id, reason):
        with self.db.connect(write=True) as connection:
            programs = connection.execute(
                "SELECT p.*, v.content_json FROM integration_programs p "
                "LEFT JOIN integration_program_versions v "
                "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                "WHERE p.integration_id=? AND p.access_status='available'",
                (integration_id,),
            ).fetchall()
            for program in programs:
                self._invalidate_program_access(connection, program, reason)

    def invalidate_program_access(self, integration_id, external_program_id, reason):
        with self.db.connect(write=True) as connection:
            program = connection.execute(
                "SELECT p.*, v.content_json FROM integration_programs p "
                "LEFT JOIN integration_program_versions v "
                "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                "WHERE p.integration_id=? AND p.external_program_id=? "
                "AND p.access_status='available'",
                (integration_id, str(external_program_id)),
            ).fetchone()
            if program:
                self._invalidate_program_access(connection, program, reason)

    @staticmethod
    def _invalidate_program_access(connection, program, reason):
        now = utc_now()
        content = json.loads(program["content_json"] or "{}")
        old_version = program["latest_version"]
        content["access_status"] = "unavailable"
        content["last_synced_at"] = now
        hash_content = dict(content)
        hash_content.pop("last_synced_at", None)
        snapshot_hash = hashlib.sha256(_json(hash_content).encode("utf-8")).hexdigest()
        version = old_version + 1
        connection.execute(
            "INSERT INTO integration_program_versions("
            "integration_program_id, version, snapshot_hash, content_json, "
            "source_record_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                program["id"],
                version,
                snapshot_hash,
                _json(content),
                program["source_record_id"],
                now,
            ),
        )
        connection.execute(
            "UPDATE integration_programs SET access_status='unavailable', "
            "latest_version=?, last_synced_at=? WHERE id=?",
            (version, now, program["id"]),
        )
        changes = {
            "access_status": {
                "before": "available",
                "after": "unavailable",
            }
        }
        connection.execute(
            "INSERT OR IGNORE INTO integration_scope_reviews("
            "integration_program_id, old_version, new_version, reason, changes_json, "
            "status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
            (
                program["id"],
                old_version,
                version,
                reason,
                _json(changes),
                now,
            ),
        )
        assets = {
            _asset_identifier(item)
            for item in content.get("in_scope_assets", [])
            if _asset_identifier(item)
        }
        for asset in assets:
            connection.execute(
                "INSERT INTO integration_scope_blocks("
                "integration_program_id, asset_identifier, reason, source_version, "
                "active, created_at) VALUES (?, ?, ?, ?, 1, ?) "
                "ON CONFLICT(integration_program_id, asset_identifier) "
                "DO UPDATE SET reason=excluded.reason, source_version=excluded.source_version, "
                "active=1",
                (program["id"], asset, reason, version, now),
            )
        Database._log(
            connection,
            "integration_program_access_lost",
            "integration_program",
            program["id"],
            "External access is unavailable; associated tasks were blocked.",
        )
        IntegrationRepository._pause_matching_plans_in_transaction(
            connection, program["local_program_id"], assets
        )

    def record_error(self, integration_id, error_code, message):
        safe_message = str(message or "Integration request failed.")[:500]
        now = utc_now()
        with self.db.connect(write=True) as connection:
            connection.execute(
                "INSERT INTO integration_errors(integration_id, error_code, message, created_at) "
                "VALUES (?, ?, ?, ?)",
                (integration_id, str(error_code)[:80], safe_message, now),
            )
            connection.execute(
                "DELETE FROM integration_errors WHERE integration_id=? AND id NOT IN "
                "(SELECT id FROM integration_errors WHERE integration_id=? "
                "ORDER BY id DESC LIMIT 200)",
                (integration_id, integration_id),
            )
            connection.execute(
                "UPDATE integration_connections SET status='error', updated_at=?, "
                "last_error_code=?, last_error=? WHERE integration_id=?",
                (now, str(error_code)[:80], safe_message, integration_id),
            )
            Database._log(
                connection,
                "integration_error",
                "integration",
                integration_id,
                f"{str(error_code)[:80]}: {safe_message}",
            )

    def errors(self, integration_id, limit=50):
        limit = max(1, min(int(limit), 200))
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT id, error_code, message, created_at FROM integration_errors "
                "WHERE integration_id=? ORDER BY id DESC LIMIT ?",
                (integration_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def program_snapshots(self, integration_id):
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT p.*, v.version, v.content_json, v.created_at AS version_created_at "
                "FROM integration_programs p LEFT JOIN integration_program_versions v "
                "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                "WHERE p.integration_id=? ORDER BY p.name COLLATE NOCASE",
                (integration_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["content"] = json.loads(item.pop("content_json") or "{}")
            result.append(item)
        return result

    def latest_program(self, integration_id, external_program_id):
        with self.db.connect() as connection:
            row = connection.execute(
                "SELECT p.*, v.content_json FROM integration_programs p "
                "LEFT JOIN integration_program_versions v "
                "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                "WHERE p.integration_id=? AND p.external_program_id=?",
                (integration_id, str(external_program_id)),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["content"] = json.loads(item.pop("content_json") or "{}")
        return item

    def store_program(self, imported):
        payload = imported.as_dict()
        hash_payload = dict(payload)
        hash_payload.pop("last_synced_at", None)
        snapshot_hash = hashlib.sha256(_json(hash_payload).encode("utf-8")).hexdigest()
        now = payload["last_synced_at"] or utc_now()
        with self.db.connect(write=True) as connection:
            existing = connection.execute(
                "SELECT * FROM integration_programs WHERE integration_id=? "
                "AND external_program_id=?",
                (payload["platform"], payload["external_program_id"]),
            ).fetchone()
            if existing is None:
                cursor = connection.execute(
                    "INSERT INTO programs(name, platform, policy_url, notes, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        payload["program_name"],
                        {
                            "hackerone": "HackerOne",
                            "bugcrowd": "Bugcrowd",
                            "yeswehack": "YesWeHack",
                            "intigriti": "Intigriti",
                        }.get(payload["platform"], payload["platform"]),
                        payload["program_url"],
                        "Imported metadata only. External scope is not local authorization.",
                        now,
                    ),
                )
                local_program_id = cursor.lastrowid
                cursor = connection.execute(
                    "INSERT INTO integration_programs("
                    "integration_id, external_program_id, source_record_id, handle, name, "
                    "program_url, policy, scope_type, restrictions_json, reward_json, "
                    "local_program_id, latest_version, access_status, scope_status, "
                    "last_synced_at, source_provenance_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
                    (
                        payload["platform"],
                        payload["external_program_id"],
                        payload["source_record_id"],
                        payload["handle"],
                        payload["program_name"],
                        payload["program_url"],
                        payload["policy"],
                        payload["scope_type"],
                        _json(payload["restrictions"]),
                        _json(payload["reward_information"]),
                        local_program_id,
                        payload["access_status"],
                        payload["scope_status"],
                        now,
                        _json(payload["data_provenance"]),
                    ),
                )
                integration_program_id = cursor.lastrowid
                Database._log(
                    connection,
                    "integration_program_imported",
                    "integration_program",
                    integration_program_id,
                    "HackerOne program metadata imported; no scope authorization granted.",
                )
                old_content = None
                old_version = 0
                old_in_scope = set()
            else:
                integration_program_id = existing["id"]
                local_program_id = existing["local_program_id"]
                old_version = existing["latest_version"]
                current = connection.execute(
                    "SELECT content_json, snapshot_hash FROM integration_program_versions "
                    "WHERE integration_program_id=? AND version=?",
                    (integration_program_id, old_version),
                ).fetchone()
                old_content = json.loads(current["content_json"]) if current else None
                old_hash = current["snapshot_hash"] if current else None
                old_in_scope = {
                    _asset_identifier(item)
                    for item in (old_content or {}).get("in_scope_assets", [])
                    if _asset_identifier(item)
                }

            if old_content is not None and old_hash == snapshot_hash:
                version = old_version
            else:
                version = old_version + 1
                connection.execute(
                    "INSERT INTO integration_program_versions("
                    "integration_program_id, version, snapshot_hash, content_json, "
                    "source_record_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        integration_program_id,
                        version,
                        snapshot_hash,
                        _json(payload),
                        payload["source_record_id"],
                        now,
                    ),
                )

            connection.execute(
                "UPDATE integration_programs SET source_record_id=?, handle=?, name=?, "
                "program_url=?, policy=?, scope_type=?, restrictions_json=?, reward_json=?, "
                "latest_version=?, access_status=?, scope_status=?, last_synced_at=?, "
                "source_provenance_json=? WHERE id=?",
                (
                    payload["source_record_id"],
                    payload["handle"],
                    payload["program_name"],
                    payload["program_url"],
                    payload["policy"],
                    payload["scope_type"],
                    _json(payload["restrictions"]),
                    _json(payload["reward_information"]),
                    version,
                    payload["access_status"],
                    payload["scope_status"],
                    now,
                    _json(payload["data_provenance"]),
                    integration_program_id,
                ),
            )

            new_in_scope = {
                _asset_identifier(item)
                for item in payload["in_scope_assets"]
                if _asset_identifier(item)
            }
            new_out_scope = {
                _asset_identifier(item)
                for item in payload["out_of_scope_assets"]
                if _asset_identifier(item)
            }
            new_unclassified = {
                _asset_identifier(item)
                for item in (
                    payload.get("unknown_scope_assets", [])
                    + payload.get("unclassified_assets", [])
                )
                if _asset_identifier(item)
            }
            new_unsupported = {
                _asset_identifier(item)
                for item in payload.get("unsupported_assets", [])
                if _asset_identifier(item)
            }
            blocks = []
            if payload["access_status"] == "unavailable":
                blocks.extend((asset, "program_access_lost") for asset in old_in_scope)
            elif payload["scope_status"] != "available":
                blocks.extend((asset, "scope_unavailable") for asset in old_in_scope)
            else:
                blocks.extend(
                    (asset, "not_in_scope") for asset in sorted(new_out_scope)
                )
                blocks.extend(
                    (asset, "eligibility_unverified")
                    for asset in sorted(new_unclassified)
                )
                blocks.extend(
                    (asset, "unsupported_asset")
                    for asset in sorted(new_unsupported)
                )
                blocks.extend(
                    (asset, "scope_removed")
                    for asset in sorted(old_in_scope - new_in_scope)
                )
            changes = self._changes(old_content, payload)
            review_reason = (
                self._review_reason(old_content, payload)
                if old_content is not None and changes
                else None
            )
            if review_reason:
                already_blocked = {asset for asset, _reason in blocks}
                blocks.extend(
                    (asset, "review_required:" + review_reason)
                    for asset in sorted((old_in_scope | new_in_scope) - already_blocked)
                )
            for asset, block_reason in blocks:
                connection.execute(
                    "INSERT INTO integration_scope_blocks("
                    "integration_program_id, asset_identifier, reason, source_version, "
                    "active, created_at) VALUES (?, ?, ?, ?, 1, ?) "
                    "ON CONFLICT(integration_program_id, asset_identifier) DO UPDATE SET "
                    "reason=excluded.reason, source_version=excluded.source_version, active=1",
                    (integration_program_id, asset, block_reason, version, now),
                )

            if review_reason:
                connection.execute(
                    "INSERT OR IGNORE INTO integration_scope_reviews("
                    "integration_program_id, old_version, new_version, reason, "
                    "changes_json, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                    (
                        integration_program_id,
                        old_version,
                        version,
                        review_reason,
                        _json(changes),
                        now,
                    ),
                )
                Database._log(
                    connection,
                    "integration_scope_review_created",
                    "integration_program",
                    integration_program_id,
                    "External scope or access changed; affected assets are blocked.",
                )

        if blocks:
            self._pause_matching_plans(
                local_program_id,
                [asset for asset, _reason in blocks],
            )
        return {
            "integration_program_id": integration_program_id,
            "local_program_id": local_program_id,
            "version": version,
            "changed": old_content is None or bool(changes),
            "review_created": bool(
                old_content is not None and changes and review_reason
            ),
        }

    @staticmethod
    def _changes(old_content, new_content):
        if old_content is None:
            return {}
        changes = {}
        for field in _REVIEW_FIELDS:
            before = old_content.get(field)
            after = new_content.get(field)
            if before == after:
                continue
            if field in (
                "in_scope_assets",
                "out_of_scope_assets",
                "scope_exclusions",
                "unsupported_assets",
                "unknown_scope_assets",
                "unclassified_assets",
            ):
                before_records = {
                    _record_identifier(item): item for item in before or []
                }
                after_records = {
                    _record_identifier(item): item for item in after or []
                }
                changes[field] = {
                    "added": [
                        after_records[key]
                        for key in sorted(after_records.keys() - before_records.keys())
                    ],
                    "removed": [
                        before_records[key]
                        for key in sorted(before_records.keys() - after_records.keys())
                    ],
                }
            else:
                changes[field] = {"before": before, "after": after}
        return changes

    @staticmethod
    def _review_reason(old_content, new_content):
        if old_content.get("access_status") != new_content.get("access_status"):
            return "program_access_changed"
        if old_content.get("scope_status") != new_content.get("scope_status"):
            return "scope_access_changed"
        if any(
            old_content.get(field) != new_content.get(field)
            for field in (
                "in_scope_assets",
                "out_of_scope_assets",
                "scope_exclusions",
                "unsupported_assets",
                "unknown_scope_assets",
                "unclassified_assets",
                "scope_coverage",
                "scope_type",
            )
        ):
            return "scope_changed"
        if old_content.get("policy") != new_content.get("policy"):
            return "policy_changed"
        if old_content.get("restrictions") != new_content.get("restrictions"):
            return "restrictions_changed"
        return None

    def mark_unseen_programs_unavailable(self, integration_id, seen_ids):
        placeholders = ",".join("?" for _ in seen_ids)
        with self.db.connect(write=True) as connection:
            query = (
                "SELECT p.*, v.content_json FROM integration_programs p "
                "LEFT JOIN integration_program_versions v "
                "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                "WHERE p.integration_id=? AND p.access_status='available'"
            )
            params = [integration_id]
            if seen_ids:
                query += f" AND p.external_program_id NOT IN ({placeholders})"
                params.extend(sorted(seen_ids))
            rows = connection.execute(query, params).fetchall()
            for row in rows:
                self._invalidate_program_access(
                    connection, row, "program_access_lost"
                )

    def _pause_matching_plans(self, local_program_id, blocked_assets):
        if not local_program_id or not blocked_assets:
            return
        with self.db.connect(write=True) as connection:
            self._pause_matching_plans_in_transaction(
                connection, local_program_id, blocked_assets
            )

    @staticmethod
    def _pause_matching_plans_in_transaction(connection, local_program_id, blocked_assets):
        plans = connection.execute(
            "SELECT plan_id, version, content_json FROM task_plans WHERE program_id=?",
            (str(local_program_id),),
        ).fetchall()
        now = utc_now()
        terminal_states = {"completed", "rejected", "stopped", "failed"}
        for plan in plans:
            try:
                content = json.loads(plan["content_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            scope_assets = content.get("scope_assets") or []
            if not any(
                scope_targets_overlap(blocked, planned)
                for blocked in blocked_assets
                for planned in scope_assets
            ):
                continue
            for step in content.get("steps") or []:
                step_id = step.get("id") if isinstance(step, dict) else None
                if not step_id:
                    continue
                current = connection.execute(
                    "SELECT state FROM plan_step_states WHERE plan_id=? "
                    "AND version=? AND step_id=?",
                    (plan["plan_id"], plan["version"], step_id),
                ).fetchone()
                if current and current["state"] in terminal_states:
                    continue
                note = "External program scope/access changed; review authorization."
                if current:
                    connection.execute(
                        "UPDATE plan_step_states SET state='stopped', note=?, updated_at=? "
                        "WHERE plan_id=? AND version=? AND step_id=?",
                        (note, now, plan["plan_id"], plan["version"], step_id),
                    )
                else:
                    connection.execute(
                        "INSERT INTO plan_step_states("
                        "plan_id, version, step_id, state, note, updated_at) "
                        "VALUES (?, ?, ?, 'stopped', ?, ?)",
                        (plan["plan_id"], plan["version"], step_id, note, now),
                    )

    def scope_blocked(self, local_program_id, asset=None):
        try:
            program_id = int(local_program_id)
        except (TypeError, ValueError):
            return False
        with self.db.connect() as connection:
            programs = connection.execute(
                "SELECT id, access_status, scope_status FROM integration_programs "
                "WHERE local_program_id=?",
                (program_id,),
            ).fetchall()
            for program in programs:
                if (
                    program["access_status"] != "available"
                    or program["scope_status"] != "available"
                ):
                    return True
                blocks = connection.execute(
                    "SELECT asset_identifier FROM integration_scope_blocks "
                    "WHERE integration_program_id=? AND active=1",
                    (program["id"],),
                ).fetchall()
                if asset is None and blocks:
                    return True
                for block in blocks:
                    if asset is not None and scope_targets_overlap(
                        block["asset_identifier"], asset
                    ):
                        return True
        return False

    def scope_blocks(self, integration_program_id=None):
        query = (
            "SELECT b.*, p.name AS program_name, p.local_program_id "
            "FROM integration_scope_blocks b JOIN integration_programs p "
            "ON p.id=b.integration_program_id WHERE b.active=1"
        )
        params = ()
        if integration_program_id is not None:
            query += " AND b.integration_program_id=?"
            params = (integration_program_id,)
        query += " ORDER BY b.created_at DESC, b.id DESC"
        with self.db.connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def reviews(self, integration_id, limit=100):
        limit = max(1, min(int(limit), 500))
        with self.db.connect() as connection:
            rows = connection.execute(
                "SELECT r.*, p.name AS program_name, p.handle "
                "FROM integration_scope_reviews r "
                "JOIN integration_programs p ON p.id=r.integration_program_id "
                "WHERE p.integration_id=? ORDER BY r.created_at DESC, r.id DESC LIMIT ?",
                (integration_id, limit),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["changes"] = json.loads(item.pop("changes_json"))
            result.append(item)
        return result

    def review_scope_change(self, review_id, note="Reviewed by user."):
        now = utc_now()
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT id FROM integration_scope_reviews WHERE id=? AND status='pending'",
                (review_id,),
            ).fetchone()
            if not row:
                return False
            connection.execute(
                "UPDATE integration_scope_reviews SET status='reviewed', "
                "reviewed_at=?, review_note=? WHERE id=?",
                (now, str(note)[:500], review_id),
            )
            Database._log(
                connection,
                "integration_scope_reviewed",
                "integration_scope_review",
                review_id,
                "Review acknowledged; external import did not grant scan authorization.",
            )
        return True

    def set_scope_block(self, block_id, active):
        now = utc_now()
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT b.id, b.asset_identifier, b.integration_program_id, "
                "p.access_status, p.scope_status, p.latest_version "
                "FROM integration_scope_blocks b JOIN integration_programs p "
                "ON p.id=b.integration_program_id WHERE b.id=?",
                (block_id,),
            ).fetchone()
            if not row:
                return False
            if not active:
                if (
                    row["access_status"] != "available"
                    or row["scope_status"] != "available"
                ):
                    return False
                latest = connection.execute(
                    "SELECT content_json FROM integration_program_versions "
                    "WHERE integration_program_id=? AND version=?",
                    (row["integration_program_id"], row["latest_version"]),
                ).fetchone()
                content = json.loads(latest["content_json"]) if latest else {}
                if not any(
                    _asset_identifier(item).casefold()
                    == row["asset_identifier"].casefold()
                    for item in content.get("in_scope_assets", [])
                ):
                    return False
                pending = connection.execute(
                    "SELECT 1 FROM integration_scope_reviews "
                    "WHERE integration_program_id=? AND status='pending' LIMIT 1",
                    (row["integration_program_id"],),
                ).fetchone()
                if pending:
                    return False
            connection.execute(
                "UPDATE integration_scope_blocks SET active=? WHERE id=?",
                (1 if active else 0, block_id),
            )
            Database._log(
                connection,
                "integration_scope_block_activated" if active else "integration_scope_block_released",
                "integration_scope_block",
                block_id,
                f"External asset block changed by a local user at {now}.",
            )
        return True
