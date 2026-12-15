"""Single-owner authentication stored only in Nubl's local SQLite database."""

import hashlib
import hmac
import re
import secrets
from storage import utc_now


_EMAIL = re.compile(r"^[^\s@]{1,128}@[^\s@]{1,190}$")
_SALT_BYTES = 16
_TOKEN_BYTES = 32
_SCRYPT_N = 1 << 15
_SCRYPT_R = 8
_SCRYPT_P = 1


def _password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=32,
        maxmem=128 * 1024 * 1024,
    )


class LocalAuthStore:
    """Create one local owner and persist revocable opaque app sessions."""

    def __init__(self, database):
        self.db = database

    def setup_required(self) -> bool:
        with self.db.connect() as connection:
            return connection.execute(
                "SELECT 1 FROM nubl_local_account WHERE id = 1"
            ).fetchone() is None

    def create_owner(self, name: str, email: str, password: str) -> dict:
        name = self._validate_name(name)
        email = self._validate_email(email)
        password = self._validate_password(password)
        salt = secrets.token_bytes(_SALT_BYTES)
        digest = _password_digest(password, salt)
        created_at = utc_now()
        token = secrets.token_urlsafe(_TOKEN_BYTES)
        with self.db.connect(write=True) as connection:
            if connection.execute(
                "SELECT 1 FROM nubl_local_account WHERE id = 1"
            ).fetchone():
                raise PermissionError("تم إعداد حساب Nubl المحلي مسبقاً.")
            connection.execute(
                """INSERT INTO nubl_local_account
                   (id, name, email, password_salt, password_hash, created_at)
                   VALUES (1, ?, ?, ?, ?, ?)""",
                (name, email, salt.hex(), digest.hex(), created_at),
            )
            self._insert_session(connection, token, created_at)
        self.db.record_audit("local_account.created", "local_account", 1, "local-only")
        return {"token": token, "user": {"name": name, "email": email}}

    def login(self, email: str, password: str) -> dict:
        email = self._validate_email(email)
        if not isinstance(password, str) or len(password) > 1024:
            raise ValueError("كلمة المرور غير صالحة.")
        with self.db.connect() as connection:
            account = connection.execute(
                "SELECT name, email, password_salt, password_hash "
                "FROM nubl_local_account WHERE id = 1"
            ).fetchone()
        if account is None:
            raise PermissionError("أنشئ حساب Nubl المحلي أولاً.")
        try:
            salt = bytes.fromhex(account["password_salt"])
            expected = bytes.fromhex(account["password_hash"])
            actual = _password_digest(password, salt)
        except (ValueError, TypeError) as error:
            raise RuntimeError("تعذر التحقق من حساب Nubl المحلي.") from error
        if email != account["email"] or not hmac.compare_digest(actual, expected):
            raise PermissionError("البريد أو كلمة المرور غير صحيحة.")
        token = secrets.token_urlsafe(_TOKEN_BYTES)
        with self.db.connect(write=True) as connection:
            self._insert_session(connection, token, utc_now())
        self.db.record_audit("local_session.created", "local_session", None, "local-only")
        return {"token": token, "user": {"name": account["name"], "email": account["email"]}}

    def create_local_session(self) -> dict:
        with self.db.connect() as connection:
            account = connection.execute(
                "SELECT name, email FROM nubl_local_account WHERE id = 1"
            ).fetchone()
        if account is None:
            raise PermissionError("أنشئ حساب Nubl المحلي أولاً.")
        token = secrets.token_urlsafe(_TOKEN_BYTES)
        with self.db.connect(write=True) as connection:
            self._insert_session(connection, token, utc_now())
        self.db.record_audit(
            "local_session.created",
            "local_session",
            None,
            "local-only",
        )
        return {"token": token, "user": {"name": account["name"], "email": account["email"]}}

    def restore(self, token: str) -> dict | None:
        token_hash = self._token_hash(token)
        if token_hash is None:
            return None
        with self.db.connect() as connection:
            row = connection.execute(
                """SELECT a.name, a.email FROM nubl_local_sessions s
                   JOIN nubl_local_account a ON a.id = s.account_id
                   WHERE s.token_hash = ? AND s.revoked_at IS NULL""",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        return {"name": row["name"], "email": row["email"]}

    def logout(self, token: str) -> bool:
        token_hash = self._token_hash(token)
        if token_hash is None:
            return False
        with self.db.connect(write=True) as connection:
            cursor = connection.execute(
                """UPDATE nubl_local_sessions SET revoked_at = ?
                   WHERE token_hash = ? AND revoked_at IS NULL""",
                (utc_now(), token_hash),
            )
            revoked = cursor.rowcount == 1
        if revoked:
            self.db.record_audit("local_session.revoked", "local_session", None, "local-only")
        return revoked

    def _insert_session(self, connection, token: str, created_at: str) -> None:
        connection.execute(
            """INSERT INTO nubl_local_sessions
               (token_hash, account_id, created_at, revoked_at)
               VALUES (?, 1, ?, NULL)""",
            (hashlib.sha256(token.encode("ascii")).hexdigest(), created_at),
        )

    @staticmethod
    def _token_hash(token: str) -> str | None:
        if not isinstance(token, str) or not 32 <= len(token) <= 256:
            return None
        try:
            token.encode("ascii")
        except UnicodeEncodeError:
            return None
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    @staticmethod
    def _validate_name(name: str) -> str:
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
            raise ValueError("الاسم مطلوب وألا يتجاوز 120 محرفاً.")
        return name.strip()

    @staticmethod
    def _validate_email(email: str) -> str:
        if not isinstance(email, str) or len(email) > 320:
            raise ValueError("البريد الإلكتروني غير صالح.")
        normalized = email.strip().lower()
        if not _EMAIL.fullmatch(normalized):
            raise ValueError("أدخل بريداً إلكترونياً صالحاً.")
        return normalized

    @staticmethod
    def _validate_password(password: str) -> str:
        if not isinstance(password, str) or not 10 <= len(password) <= 1024:
            raise ValueError("استخدم كلمة مرور من 10 محارف على الأقل.")
        return password
