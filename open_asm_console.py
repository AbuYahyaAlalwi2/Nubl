import json
from pathlib import Path

from PySide6.QtCore import QStandardPaths, QUrl
from PySide6.QtWebEngineCore import (
    QWebEnginePage,
    QWebEngineProfile,
    QWebEngineScript,
    QWebEngineUrlRequestInterceptor,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QVBoxLayout, QWidget


class _LocalOnlyWebEnginePage(QWebEnginePage):
    def __init__(self, profile, parent, allowed_url):
        super().__init__(profile, parent)
        self.allowed_origin = (
            allowed_url.scheme(),
            allowed_url.host(),
            allowed_url.port(),
        )

    def acceptNavigationRequest(self, url, navigation_type, is_main_frame):
        if not self._is_local_origin(url):
            return False
        return super().acceptNavigationRequest(url, navigation_type, is_main_frame)

    def _is_local_origin(self, url):
        scheme, host, port = self.allowed_origin
        return (
            url.scheme() in {"http", "https"}
            and host == "127.0.0.1"
            and url.scheme() == scheme
            and url.host() == host
            and url.port() == port
        )

class _LocalOnlyRequestInterceptor(QWebEngineUrlRequestInterceptor):
    def __init__(self, allowed_url, api_url=None, parent=None):
        super().__init__(parent)
        self.allowed_origins = [
            (
                allowed_url.scheme(),
                allowed_url.host(),
                allowed_url.port(),
            )
        ]
        if api_url is not None:
            api_url = QUrl(api_url)
            self.allowed_origins.append(
                (
                    api_url.scheme(),
                    api_url.host(),
                    api_url.port(),
                )
            )

    def interceptRequest(self, info):
        url = info.requestUrl()
        if url.scheme() in {"data", "blob", "qrc", "about"}:
            return
        if url.scheme() not in {"http", "https", "ws", "wss"}:
            info.block(True)
            return
        for origin in self.allowed_origins:
            scheme, host, port = origin
            expected_schemes = {
                scheme,
                "ws" if scheme == "http" else "wss",
            }
            if (
                host == "127.0.0.1"
                and url.scheme() in expected_schemes
                and url.host() == host
                and url.port() == port
            ):
                return
        info.block(True)


class OpenAsmConsolePage(QWidget):
    def __init__(
        self,
        url: str,
        api_url: str | None = None,
        api_token: str | None = None,
        parent=None,
    ):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        self.view = QWebEngineView(self)
        allowed_url = QUrl(url)
        profile_path = (
            Path(
                QStandardPaths.writableLocation(
                    QStandardPaths.StandardLocation.AppLocalDataLocation
                )
            )
            / "open-asm-console"
        )
        storage_path = profile_path / "storage"
        cache_path = profile_path / "cache"
        storage_path.mkdir(parents=True, exist_ok=True)
        cache_path.mkdir(parents=True, exist_ok=True)
        self.profile = QWebEngineProfile("Nubl", self)
        self.profile.setPersistentStoragePath(str(storage_path))
        self.profile.setCachePath(str(cache_path))
        self.profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.ForcePersistentCookies
        )
        self.interceptor = _LocalOnlyRequestInterceptor(
            allowed_url,
            api_url,
            self.profile,
        )
        self.profile.setUrlRequestInterceptor(self.interceptor)
        self.page = _LocalOnlyWebEnginePage(
            self.profile,
            self.view,
            allowed_url,
        )
        if api_url and api_token:
            bridge_script = QWebEngineScript()
            bridge_script.setName("nubl-local-api")
            bridge_script.setInjectionPoint(
                QWebEngineScript.InjectionPoint.DocumentCreation
            )
            bridge_script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            bridge_script.setRunsOnSubFrames(False)
            bridge_script.setSourceCode(
                "Object.defineProperty(window, '__NUBL_LOCAL_API__', "
                "{ value: Object.freeze(%s), configurable: false });"
                % json.dumps(
                    {"url": api_url.rstrip("/"), "token": api_token},
                    separators=(",", ":"),
                )
            )
            self.page.scripts().insert(bridge_script)
        self.view.setPage(self.page)
        layout.addWidget(self.view, 1)
        self.view.setUrl(allowed_url)
