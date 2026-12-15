"""إصدار وحفظ التصاريح الموقّعة (Capability) للفحص النشط الآمن.

مفتاح التوقيع (HMAC-SHA256) يُخزَّن في Windows Credential Manager عبر keyring،
مع بديل ملفي محلي بصلاحيات مقيّدة عند تعذّر الوصول إلى مخزن النظام. لا يُرسل
هذا الملف أي طلب شبكة إلى الأهداف.
"""

import base64
import hashlib
import os
import secrets
import stat
from datetime import datetime, timedelta, timezone

from core.runner.capability import (
    Capability,
    TechniqueClass,
    issue_capability,
    verify_signature,
)

_KEY_SERVICE = "Nubl-Capability"
_KEY_ACCOUNT = "capability-signing-key"
_KEY_FILE_NAME = "capability_signing.key"


class CapabilityStoreError(RuntimeError):
    """يُرفع عند تعذّر تحميل أو إنشاء مفتاح التوقيع."""


def policy_snapshot_hash(db, program_id):
    """يبني بصمة sha256 لنسخة السياسة/النطاق الحالية المرتبطة بالبرنامج."""
    versions = db.policies(program_id)
    if versions and versions[0].get("sha256"):
        return "sha256:" + str(versions[0]["sha256"]).lower()
    scope = sorted(
        str(asset["value"]).strip().lower()
        for asset in db.assets()
        if asset["program_id"] == program_id
    )
    digest = hashlib.sha256(
        "\n".join(scope).encode("utf-8")
    ).hexdigest()
    return "sha256:" + digest


class CapabilityStore:
    """يدير مفتاح التوقيع وإصدار التصاريح وحفظها في SQLite المحلي."""

    def __init__(self, db, signing_key=None, default_ttl_minutes=60):
        if isinstance(default_ttl_minutes, bool) or not isinstance(
            default_ttl_minutes, int
        ) or not 1 <= default_ttl_minutes <= 24 * 60:
            raise ValueError("مدة صلاحية التصريح غير صالحة.")
        self.db = db
        self._signing_key = signing_key
        self.default_ttl_minutes = default_ttl_minutes

    def signing_key(self):
        if self._signing_key is None:
            self._signing_key = self._resolve_signing_key()
        return self._signing_key

    def _resolve_signing_key(self):
        try:
            return _load_key_from_keyring()
        except CapabilityStoreError:
            return _load_or_create_file_key(self.db)

    def issue(
        self,
        *,
        program_id,
        asset,
        policy_snapshot_hash,
        rate_limit="1 req/s",
        issued_by="local-user",
        ttl_minutes=None,
        technique_class=TechniqueClass.ACTIVE_SAFE,
        now=None,
    ):
        host = _normalize_host(asset)
        created = now or datetime.now(timezone.utc)
        ttl = ttl_minutes or self.default_ttl_minutes
        capability = issue_capability(
            program_id=str(program_id),
            asset_pattern=host,
            technique_class=technique_class,
            rate_limit=rate_limit,
            issued_by=issued_by,
            policy_snapshot_hash=policy_snapshot_hash,
            signing_key=self.signing_key(),
            issued_at=created,
            expires_at=created + timedelta(minutes=ttl),
        )
        self.db.add_capability_grant(capability)
        return capability

    def grant_for_asset(
        self,
        program_id,
        asset,
        now=None,
        technique_class=TechniqueClass.ACTIVE_SAFE,
    ):
        """يعيد أحدث تصريح صالح (توقيع + صلاحية) للأصل والفئة المحددين أو None."""
        try:
            host = _normalize_host(asset)
        except ValueError:
            return None
        if isinstance(technique_class, str):
            technique_class = TechniqueClass(technique_class)
        current = now or datetime.now(timezone.utc)
        for row in self.db.capability_grants(program_id=str(program_id)):
            try:
                capability = _row_to_capability(row)
            except (TypeError, ValueError, KeyError):
                continue
            if capability.asset_pattern != host:
                continue
            if capability.technique_class is not technique_class:
                continue
            if _parse_utc(capability.expires_at) <= current:
                continue
            try:
                if not verify_signature(capability, self.signing_key()):
                    continue
            except (TypeError, ValueError):
                continue
            return capability
        return None


def revoke_local_grants(db):
    """يحذف كل التصاريح المحفوظة (يتجاوز قيد append-only عبر إسقاط الجدول)."""
    with db.connect(write=True) as connection:
        connection.execute("DROP TRIGGER IF EXISTS capability_grants_no_delete")
        connection.execute("DELETE FROM capability_grants")
    return True


def _row_to_capability(row):
    payload = row.get("payload") or {}
    return Capability(
        id=payload["id"],
        program_id=payload["program_id"],
        asset_pattern=payload["asset_pattern"],
        technique_class=TechniqueClass(payload["technique_class"]),
        rate_limit=payload["rate_limit"],
        issued_at=payload["issued_at"],
        expires_at=payload["expires_at"],
        issued_by=payload["issued_by"],
        policy_snapshot_hash=payload["policy_snapshot_hash"],
        signature=row["signature"],
    )


def _normalize_host(asset):
    from urllib.parse import urlsplit

    if not isinstance(asset, str) or not asset.strip():
        raise ValueError("الأصل مطلوب لإنشاء التصريح.")
    value = asset.strip()
    parsed = urlsplit(value if "://" in value else "//" + value)
    host = parsed.hostname
    if not host or "*" in host:
        raise ValueError("يجب أن يكون الأصل مضيفاً محدداً بلا wildcard.")
    return host.lower().rstrip(".")


def _parse_utc(value):
    if not isinstance(value, str):
        raise TypeError("صيغة الوقت غير صالحة.")
    parsed = datetime.fromisoformat(value)
    return parsed.astimezone(timezone.utc)


def _load_key_from_keyring():
    try:
        import keyring
        from keyring.backends.Windows import WinVaultKeyring
    except ImportError as error:
        raise CapabilityStoreError("مخزن مفاتيح النظام غير متاح.") from error
    try:
        keyring.set_keyring(WinVaultKeyring())
        stored = keyring.get_password(_KEY_SERVICE, _KEY_ACCOUNT)
        if stored:
            key = base64.b64decode(stored)
            if len(key) >= 32:
                return key
        key = secrets.token_bytes(32)
        keyring.set_password(_KEY_SERVICE, _KEY_ACCOUNT, base64.b64encode(key).decode("ascii"))
        return key
    except CapabilityStoreError:
        raise
    except Exception as error:  # noqa: BLE001 - keyring backends raise varied errors
        raise CapabilityStoreError("تعذر الوصول إلى مخزن مفاتيح النظام.") from error


def _load_or_create_file_key(db):
    path = db.path.parent / _KEY_FILE_NAME
    if path.exists():
        raw = path.read_bytes()
        key = base64.b64decode(raw) if raw else b""
        if len(key) >= 32:
            return key
    key = secrets.token_bytes(32)
    path.write_bytes(base64.b64encode(key))
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return key
