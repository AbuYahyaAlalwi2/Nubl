import os
import re

_SERVICE_NAMES = {
    "hackerone": "Nubl.HackerOne",
    "bugcrowd": "Nubl.Bugcrowd",
    "yeswehack": "Nubl.YesWeHack",
    "intigriti": "Nubl.Intigriti",
}


class CredentialStoreError(RuntimeError):
    pass


class WindowsCredentialStore:
    def __init__(self, backend=None):
        if backend is None:
            if os.name != "nt":
                raise CredentialStoreError(
                    "Windows Credential Manager is available only on Windows."
                )
            try:
                from keyring.backends.Windows import WinVaultKeyring
                backend = WinVaultKeyring()
            except Exception as error:
                raise CredentialStoreError(
                    "Windows Credential Manager could not be initialized."
                ) from error
        self._backend = backend

    def save(self, account, secret, *, integration_id="hackerone"):
        if not account or not secret:
            raise ValueError("An account identifier and API token are required.")
        try:
            self._backend.set_password(
                self._service_name(integration_id), account, secret
            )
        except Exception as error:
            raise CredentialStoreError(
                "The API token could not be saved in Windows Credential Manager."
            ) from error

    def read(self, account, *, integration_id="hackerone"):
        if not account:
            return None
        try:
            return self._backend.get_password(
                self._service_name(integration_id), account
            )
        except Exception as error:
            raise CredentialStoreError(
                "The API token could not be read from Windows Credential Manager."
            ) from error

    def delete(self, account, *, integration_id="hackerone"):
        if not account:
            return
        try:
            self._backend.delete_password(
                self._service_name(integration_id), account
            )
        except Exception as error:
            raise CredentialStoreError(
                "The API token could not be removed from Windows Credential Manager."
            ) from error

    @staticmethod
    def _service_name(integration_id):
        integration_id = str(integration_id or "")
        if integration_id in _SERVICE_NAMES:
            return _SERVICE_NAMES[integration_id]
        if not re.fullmatch(r"[a-z0-9_-]{1,40}", integration_id):
            raise ValueError("Invalid integration identifier.")
        return "Nubl." + integration_id
