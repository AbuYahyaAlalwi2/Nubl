from computer_adapters import OpenClawAdapter as _OpenClawAdapter


class OpenClawAdapter:
    VERSION = "1.0"
    ALLOWED_ACTIONS = frozenset({"read_screen"})

    def __init__(self, endpoint=None, enabled=False):
        self._adapter = _OpenClawAdapter(endpoint=endpoint, enabled=enabled)

    def status(self):
        status = self._adapter.status()
        status["allowed_actions"] = sorted(self.ALLOWED_ACTIONS)
        status["external_navigation"] = False
        status["credential_submission"] = False
        return status

    def execute(self, action, arguments=None, human_approved=False):
        if action not in self.ALLOWED_ACTIONS:
            raise PermissionError(
                "OpenClaw محصور بقراءة الشاشة؛ التنقل والإدخال وإرسال البيانات معطّل."
            )
        if arguments not in (None, {}):
            raise ValueError("قراءة الشاشة لا تقبل معاملات إضافية.")
        if not human_approved:
            raise PermissionError("يلزم تأكيد بشري صريح لقراءة الشاشة.")
        return self._adapter.execute(
            action,
            {},
            human_approved=True,
        )
