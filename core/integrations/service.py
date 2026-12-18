from core.integrations.errors import IntegrationAPIError
from core.integrations.hackerone import HackerOneConnector
from core.integrations.models import INTEGRATION_CATEGORIES
from core.integrations.registry import IntegrationRegistry
from core.integrations.repository import IntegrationRepository
from core.integrations.secrets import CredentialStoreError, WindowsCredentialStore


class IntegrationOperationError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class IntegrationService:
    def __init__(
        self,
        database,
        *,
        credential_store=None,
        connector=None,
    ):
        self.repository = IntegrationRepository(database)
        self._credential_error = None
        if credential_store is not None:
            self.credentials = credential_store
        else:
            try:
                self.credentials = WindowsCredentialStore()
            except CredentialStoreError as error:
                self.credentials = None
                self._credential_error = error
        self.connector = connector or HackerOneConnector()
        self.registry = IntegrationRegistry()
        self.registry.register_connector(self.connector)

    def definitions(self, category=None):
        return self.registry.definitions(category)

    def categories(self):
        return INTEGRATION_CATEGORIES

    def status(self):
        return self.repository.connection(self.connector.integration_id)

    def connect(self, username, api_token):
        username = (username or "").strip()
        if not username or not api_token:
            raise IntegrationOperationError(
                "missing_credentials", "أدخل معرّف الحساب وبيانات الاعتماد."
            )
        self._require_credential_store()
        previous_connection = self.status()
        previous_username = (
            previous_connection.get("username") if previous_connection else ""
        )
        previous_token = (
            self._credential_read(previous_username) if previous_username else None
        )
        try:
            self.connector.test_connection(username, api_token)
            self._credential_save(username, api_token)
            try:
                self.repository.save_connection(
                    self.connector.integration_id,
                    self.connector.definition().category,
                    username,
                )
            except Exception:
                if previous_username == username and previous_token is not None:
                    self._credential_save(username, previous_token)
                else:
                    self._credential_delete(username)
                raise
            if previous_username and previous_username != username:
                self.repository.invalidate_cached_access(
                    self.connector.integration_id, "account_changed"
                )
            if previous_username and previous_username != username and previous_token:
                try:
                    self._credential_delete(previous_username)
                except CredentialStoreError:
                    self.repository.record_notice(
                        self.connector.integration_id,
                        "credential_cleanup_warning",
                        "A replaced Windows credential could not be removed.",
                    )
        except IntegrationAPIError as error:
            self.repository.record_error(
                self.connector.integration_id, error.code, error.message
            )
            raise IntegrationOperationError(error.code, error.message) from None
        except CredentialStoreError as error:
            self.repository.record_error(
                self.connector.integration_id,
                "credential_store_error",
                str(error),
            )
            raise IntegrationOperationError(
                "credential_store_error", str(error)
            ) from None
        except Exception:
            raise
        return self.status()

    def test_connection(self):
        username, api_token = self._saved_credentials()
        try:
            self.connector.test_connection(username, api_token)
        except IntegrationAPIError as error:
            self.repository.set_test_result(
                self.connector.integration_id,
                False,
                error.code,
                error.message,
            )
            if error.code in (
                "authentication_failed",
                "permission_denied",
                "resource_unavailable",
            ):
                self.repository.invalidate_cached_access(
                    self.connector.integration_id, error.code
                )
            self.repository.record_error(
                self.connector.integration_id, error.code, error.message
            )
            raise IntegrationOperationError(error.code, error.message) from None
        self.repository.set_test_result(self.connector.integration_id, True)
        return {"connected": True}

    def available_programs(self):
        username, api_token = self._saved_credentials()
        try:
            return self.connector.available_programs(username, api_token)
        except IntegrationAPIError as error:
            if error.code == "authentication_failed":
                self.repository.set_test_result(
                    self.connector.integration_id,
                    False,
                    error.code,
                    error.message,
                )
                self.repository.invalidate_cached_access(
                    self.connector.integration_id, error.code
                )
            self.repository.record_error(
                self.connector.integration_id, error.code, error.message
            )
            raise IntegrationOperationError(error.code, error.message) from None

    def disconnect(self):
        connection = self.status()
        if not connection:
            return
        username = connection.get("username", "")
        self._require_credential_store()
        try:
            if username and self._credential_read(username) is not None:
                self._credential_delete(username)
        except CredentialStoreError as error:
            raise IntegrationOperationError(
                "credential_store_error", str(error)
            ) from None
        self.repository.disconnect(self.connector.integration_id)

    def sync_programs(self):
        username, api_token = self._saved_credentials()
        previous = {
            row["external_program_id"]: row["content"]
            for row in self.repository.program_snapshots(
                self.connector.integration_id
            )
        }
        try:
            imported, warnings, seen_ids = self.connector.sync_programs(
                username,
                api_token,
                previous_programs=previous,
            )
            results = [
                self.repository.store_program(program)
                for program in imported
            ]
            self.repository.mark_unseen_programs_unavailable(
                self.connector.integration_id, seen_ids
            )
            for warning in warnings:
                self.repository.record_notice(
                    self.connector.integration_id,
                    warning["code"],
                    warning["message"],
                )
        except IntegrationAPIError as error:
            if error.code in (
                "authentication_failed",
                "permission_denied",
                "resource_unavailable",
            ):
                self.repository.invalidate_cached_access(
                    self.connector.integration_id, error.code
                )
            self.repository.record_error(
                self.connector.integration_id, error.code, error.message
            )
            raise IntegrationOperationError(error.code, error.message) from None
        self.repository.set_sync_result(self.connector.integration_id, True)
        return {
            "programs_seen": len(imported),
            "programs_changed": sum(1 for result in results if result["changed"]),
            "reviews_created": sum(1 for result in results if result["review_created"]),
            "warnings": len(warnings),
        }

    def sync_selected_program(self, external_program_id):
        external_program_id = str(external_program_id or "").strip()
        if not external_program_id:
            raise IntegrationOperationError(
                "program_selection_required", "اختر برنامجاً واحداً قبل الاستيراد."
            )
        username, api_token = self._saved_credentials()
        previous_row = self.repository.latest_program(
            self.connector.integration_id, external_program_id
        )
        previous_programs = (
            {external_program_id: previous_row["content"]} if previous_row else {}
        )
        try:
            imported, warnings, _seen_ids = self.connector.sync_programs(
                username,
                api_token,
                previous_programs=previous_programs,
                selected_program_id=external_program_id,
            )
            if (
                len(imported) != 1
                or imported[0].external_program_id != external_program_id
            ):
                raise IntegrationAPIError(
                    "invalid_response",
                    "The connector did not return exactly the selected program.",
                )
            result = self.repository.store_program(imported[0])
            for warning in warnings:
                self.repository.record_notice(
                    self.connector.integration_id,
                    warning["code"],
                    warning["message"],
                )
        except IntegrationAPIError as error:
            if error.code == "authentication_failed":
                self.repository.invalidate_cached_access(
                    self.connector.integration_id, error.code
                )
            elif error.code in ("permission_denied", "resource_unavailable"):
                self.repository.invalidate_program_access(
                    self.connector.integration_id, external_program_id, error.code
                )
            self.repository.record_error(
                self.connector.integration_id, error.code, error.message
            )
            raise IntegrationOperationError(error.code, error.message) from None
        self.repository.set_sync_result(self.connector.integration_id, True)
        return {
            "programs_seen": 1,
            "programs_changed": int(result["changed"]),
            "reviews_created": int(result["review_created"]),
            "warnings": len(warnings),
        }

    def programs(self):
        return self.repository.program_snapshots(self.connector.integration_id)

    def errors(self, limit=50):
        return self.repository.errors(self.connector.integration_id, limit)

    def reviews(self, limit=100):
        return self.repository.reviews(self.connector.integration_id, limit)

    def scope_blocks(self):
        return self.repository.scope_blocks()

    def review_scope_change(self, review_id):
        if not self.repository.review_scope_change(review_id):
            raise IntegrationOperationError(
                "review_unavailable", "لم تعد مراجعة النطاق معلقة."
            )
        return True

    def set_scope_block(self, block_id, active):
        if not self.repository.set_scope_block(block_id, active):
            raise IntegrationOperationError(
                "scope_block_not_releasable",
                "لا يمكن رفع الحظر قبل توفر النطاق ومراجعته وظهور الأصل داخله.",
            )
        return True

    def _saved_credentials(self):
        connection = self.status()
        if not connection or not connection.get("username"):
            raise IntegrationOperationError(
                "not_connected",
                f"اربط حساب {self.connector.definition().name} أولاً.",
            )
        try:
            self._require_credential_store()
            api_token = self._credential_read(connection["username"])
        except CredentialStoreError as error:
            raise IntegrationOperationError(
                "credential_store_error", str(error)
            ) from None
        if not api_token:
            raise IntegrationOperationError(
                "credential_missing",
                "لم يُعثر على بيانات الاعتماد في Windows Credential Manager؛ أعد الربط.",
            )
        return connection["username"], api_token

    def _credential_save(self, account, secret):
        self.credentials.save(
            account, secret, integration_id=self.connector.integration_id
        )

    def _credential_read(self, account):
        return self.credentials.read(
            account, integration_id=self.connector.integration_id
        )

    def _credential_delete(self, account):
        self.credentials.delete(
            account, integration_id=self.connector.integration_id
        )

    def _require_credential_store(self):
        if self.credentials is None:
            message = (
                str(self._credential_error)
                if self._credential_error
                else "Windows Credential Manager is unavailable."
            )
            raise IntegrationOperationError("credential_store_error", message)
