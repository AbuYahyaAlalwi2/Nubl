import json
from pathlib import Path

from PySide6.QtCore import QStandardPaths, QTimer, Qt, QUrl
from PySide6.QtWebEngineCore import (
    QWebEnginePage,
    QWebEngineProfile,
    QWebEngineScript,
    QWebEngineUrlRequestInterceptor,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import (
    QLabel,
    QProgressBar,
    QPushButton,
    QStackedLayout,
    QVBoxLayout,
    QWidget,
)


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
        injection_url: str | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self._render_complete = False
        self._navigation_generation = 0
        self._content_wait_ms = 0
        self._pending_failure_generation = 0

        self.stack_layout = QStackedLayout(self)
        self.view = QWebEngineView(self)
        self.status_page = QWidget(self)
        self.status_page.setStyleSheet("background:#f8fafc; color:#0f172a;")
        status_layout = QVBoxLayout(self.status_page)
        status_layout.setContentsMargins(32, 32, 32, 32)
        status_layout.setSpacing(12)
        status_layout.addStretch(1)
        self.status_label = QLabel("جارٍ تحميل واجهة OpenASM المحلية…", self.status_page)
        self.status_label.setStyleSheet("font-size:18px;font-weight:600;")
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_detail = QLabel("يتم الاتصال بالخدمة المحلية ثم إظهار لوحة العمل.", self.status_page)
        self.status_detail.setWordWrap(True)
        self.status_detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.progress = QProgressBar(self.status_page)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.setFixedWidth(320)
        self.retry_button = QPushButton("إعادة المحاولة", self.status_page)
        self.retry_button.setVisible(False)
        self.retry_button.clicked.connect(self._retry_load)
        status_layout.addWidget(self.status_label, 0, Qt.AlignmentFlag.AlignHCenter)
        status_layout.addWidget(self.status_detail, 0, Qt.AlignmentFlag.AlignHCenter)
        status_layout.addWidget(self.progress, 0, Qt.AlignmentFlag.AlignHCenter)
        status_layout.addWidget(self.retry_button, 0, Qt.AlignmentFlag.AlignHCenter)
        status_layout.addStretch(1)
        self.stack_layout.addWidget(self.view)
        self.stack_layout.addWidget(self.status_page)
        self.stack_layout.setCurrentWidget(self.status_page)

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
        if injection_url:
            injection_script = QWebEngineScript()
            injection_script.setName("nubl-openasm-cards")
            injection_script.setInjectionPoint(
                QWebEngineScript.InjectionPoint.DocumentCreation
            )
            injection_script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            injection_script.setRunsOnSubFrames(False)
            injection_script.setSourceCode(
                "(() => { const load = () => { if (document.querySelector('script[data-nubl-openasm-cards]')) return; "
                "const script = document.createElement('script'); script.dataset.nublOpenasmCards = 'true'; "
                "script.src = %s; script.async = false; (document.head || document.documentElement).appendChild(script); }; "
                "if (document.head || document.documentElement) load(); else document.addEventListener('DOMContentLoaded', load, { once: true }); })();"
                % json.dumps(injection_url, separators=(",", ":"))
            )
            self.page.scripts().insert(injection_script)
        self.view.setPage(self.page)
        self.view.loadStarted.connect(self._on_load_started)
        self.view.loadProgress.connect(self._on_load_progress)
        self.view.loadFinished.connect(self._on_load_finished)
        self.page.renderProcessTerminated.connect(self._on_render_process_terminated)

        self._content_timer = QTimer(self)
        self._content_timer.setInterval(250)
        self._content_timer.timeout.connect(self._probe_content)
        self._failure_timer = QTimer(self)
        self._failure_timer.setSingleShot(True)
        self._failure_timer.timeout.connect(self._show_pending_load_failure)
        self._render_timeout_timer = QTimer(self)
        self._render_timeout_timer.setSingleShot(True)
        self._render_timeout_timer.timeout.connect(self._on_render_timeout)
        self.view.setUrl(allowed_url)

    def _on_load_started(self):
        self._navigation_generation += 1
        self._failure_timer.stop()
        self._content_timer.stop()
        self._render_timeout_timer.stop()
        if not self._render_complete:
            self._show_loading()

    def _on_load_progress(self, progress):
        if not self._render_complete:
            self.progress.setValue(max(0, min(100, int(progress))))

    def _on_load_finished(self, succeeded):
        if self._render_complete:
            return
        if not succeeded:
            self._pending_failure_generation = self._navigation_generation
            self._failure_timer.start(1000)
            return
        self._failure_timer.stop()
        self.status_label.setText("تم تحميل الصفحة؛ جارٍ إظهار واجهة OpenASM…")
        self.status_detail.setText("قد يستغرق بدء لوحة العمل بضع ثوانٍ.")
        self.progress.setValue(100)
        self._content_wait_ms = 0
        self._content_timer.start()
        self._render_timeout_timer.start(30000)
        self._probe_content()

    def _probe_content(self):
        generation = self._navigation_generation
        self.page.runJavaScript(
            "Boolean(document.body && document.body.innerText.trim())",
            lambda has_content, request_generation=generation: self._on_content_probe(
                request_generation, has_content
            ),
        )

    def _on_content_probe(self, generation, has_content):
        if generation != self._navigation_generation or self._render_complete:
            return
        if bool(has_content):
            self._render_complete = True
            self._content_timer.stop()
            self._failure_timer.stop()
            self._render_timeout_timer.stop()
            self.stack_layout.setCurrentWidget(self.view)
            return
        self._content_wait_ms += self._content_timer.interval()
        if self._content_wait_ms >= 30000:
            self._show_failure("لم يظهر محتوى الواجهة خلال 30 ثانية.")

    def _on_render_timeout(self):
        if not self._render_complete:
            self._show_failure("انتهت مهلة عرض واجهة OpenASM (30 ثانية).")

    def _show_pending_load_failure(self):
        if (
            not self._render_complete
            and self._pending_failure_generation == self._navigation_generation
        ):
            self._show_failure("لم يكتمل تحميل صفحة OpenASM المحلية.")

    def _on_render_process_terminated(self, status, exit_code):
        self._show_failure(
            "توقفت عملية عرض الصفحة ({}، رمز {}).".format(status, exit_code)
        )

    def _show_loading(self):
        self.status_label.setText("جارٍ تحميل واجهة OpenASM المحلية…")
        self.status_detail.setText("يتم الاتصال بالخدمة المحلية ثم إظهار لوحة العمل.")
        self.progress.setVisible(True)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.retry_button.setVisible(False)
        self.stack_layout.setCurrentWidget(self.status_page)

    def _show_failure(self, message):
        self._render_complete = False
        self._content_timer.stop()
        self._failure_timer.stop()
        self._render_timeout_timer.stop()
        self.status_label.setText("تعذر عرض واجهة OpenASM")
        self.status_detail.setText(
            "{}\nالعنوان: {}".format(message, self._current_page_address())
        )
        self.progress.setVisible(False)
        self.retry_button.setVisible(True)
        self.stack_layout.setCurrentWidget(self.status_page)

    def _current_page_address(self):
        url = self.view.url()
        path = url.path() or "/"
        return "{}://{}{}".format(url.scheme(), url.host(), path)

    def _retry_load(self):
        self._render_complete = False
        self._failure_timer.stop()
        self._content_timer.stop()
        self._render_timeout_timer.stop()
        self._show_loading()
        self.view.reload()
