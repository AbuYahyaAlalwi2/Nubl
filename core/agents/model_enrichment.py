import json

from core.ai_gateway import AIGateway, ModelRouter
from core.agents.audit_utils import canonical_sha256
from dataset_exporter import redact_private_text


_TASK_COMMANDS = {
    "hypothesis_suggestions": "اقترح فرضيات لتحليل تناقضات محلية",
    "report_drafts": "اكتب تقريراً تحليلياً محلياً",
}
_CATEGORIES = {"authentication", "access_control", "data_exposure", "configuration", "api", "other"}
_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}


class AgentModelEnricher:
    MAX_INPUT_BYTES = 16_000
    MAX_SUMMARY_CHARS = 1_000
    MAX_CONSIDERATIONS = 5
    MAX_CONSIDERATION_CHARS = 300

    def __init__(
        self,
        settings,
        credential_getter,
        model_router=None,
        gateway_factory=AIGateway,
    ):
        self.settings = settings
        self.credential_getter = credential_getter
        self.model_router = model_router or ModelRouter()
        self.gateway_factory = gateway_factory

    def preview_route(self, task_type):
        if task_type not in _TASK_COMMANDS:
            raise ValueError("نوع إثراء النموذج غير مدعوم.")
        try:
            route = self.model_router.resolve(
                _TASK_COMMANDS[task_type],
                self.settings,
                self.credential_getter,
            )
        except (OSError, RuntimeError, ValueError) as error:
            return {
                "status": "failed",
                "task_type": task_type,
                "reason": redact_private_text(str(error))[:300],
            }
        if route is None:
            return None
        return {
            "provider": route.provider,
            "model": route.model,
        }

    def enrich(self, task_type, payload):
        if task_type not in _TASK_COMMANDS:
            raise ValueError("نوع إثراء النموذج غير مدعوم.")
        safe_payload = self._sanitize_payload(task_type, payload)
        input_sha256 = canonical_sha256(safe_payload)
        encoded = json.dumps(
            safe_payload,
            ensure_ascii=False,
            sort_keys=True,
        )
        if len(encoded.encode("utf-8")) > self.MAX_INPUT_BYTES:
            raise ValueError("ملخص الإثراء يتجاوز الحد المسموح.")

        try:
            route = self.model_router.resolve(
                _TASK_COMMANDS[task_type],
                self.settings,
                self.credential_getter,
            )
        except (OSError, RuntimeError, ValueError) as error:
            return {
                "status": "failed",
                "task_type": task_type,
                "reason": redact_private_text(str(error))[:300],
                "input_sha256": input_sha256,
                "model_requests_attempted": 0,
            }
        if route is None:
            return {
                "status": "unavailable",
                "task_type": task_type,
                "reason": "لا يوجد مزود مفعّل ومسموح لهذه المهمة.",
                "input_sha256": input_sha256,
                "model_requests_attempted": 0,
            }

        try:
            response = self.gateway_factory(
                route.provider,
                route.model,
                route.api_key,
            ).chat([
                {
                    "role": "system",
                    "content": (
                        "حلّل الملخص المحلي المنقح فقط. لا تستنتج وجود ثغرة أو "
                        "تصريح أو علاقة سببية. أعد JSON صالحاً حصراً بالمفاتيح "
                        "summary وconsiderations؛ اجعلها فرضيات للمراجعة البشرية، "
                        "ولا تضف روابط أو مسارات أو أسماء أو أسرار."
                    ),
                },
                {
                    "role": "user",
                    "content": encoded,
                },
            ])
            decoded = json.loads(response.text)
            if not isinstance(decoded, dict):
                raise ValueError("استجابة الإثراء ليست JSON object.")
            summary = decoded.get("summary", "")
            considerations = decoded.get("considerations", [])
            if not isinstance(summary, str) or not isinstance(considerations, list):
                raise ValueError("شكل استجابة الإثراء غير صالح.")
            summary = self._clean_model_text(summary, self.MAX_SUMMARY_CHARS)
            cleaned_considerations = [
                self._clean_model_text(item, self.MAX_CONSIDERATION_CHARS)
                for item in considerations[:self.MAX_CONSIDERATIONS]
                if isinstance(item, str)
            ]
            return {
                "status": "completed",
                "task_type": task_type,
                "provider": route.provider,
                "model": route.model,
                "summary": summary,
                "considerations": cleaned_considerations,
                "input_sha256": input_sha256,
                "model_requests_attempted": 1,
            }
        except (OSError, RuntimeError, ValueError, TypeError) as error:
            return {
                "status": "failed",
                "task_type": task_type,
                "provider": route.provider,
                "model": route.model,
                "reason": redact_private_text(str(error))[:300],
                "input_sha256": input_sha256,
                "model_requests_attempted": 1,
            }

    @staticmethod
    def _sanitize_payload(task_type, payload):
        if not isinstance(payload, dict):
            raise ValueError("ملخص الإثراء غير صالح.")
        if task_type == "hypothesis_suggestions":
            signals = payload.get("policy_signals", {})
            candidate_types = payload.get("candidate_types", [])
            if (
                not isinstance(signals, dict)
                or any(
                    not isinstance(key, str)
                    or not isinstance(value, bool)
                    for key, value in signals.items()
                )
                or not isinstance(candidate_types, list)
            ):
                raise ValueError("مؤشرات السياسة غير صالحة.")
            return {
                "policy_signals": {
                    key: value
                    for key, value in signals.items()
                    if key in {
                        "authentication_required",
                        "csp_required",
                        "admin_feature_excluded",
                    }
                },
                "candidate_types": sorted({
                    item
                    for item in candidate_types[:100]
                    if isinstance(item, str)
                    and item
                    and len(item) <= 80
                }),
            }
        if task_type == "report_drafts":
            finding_count = payload.get("finding_count")
            severity_counts = payload.get("severity_counts", {})
            category_counts = payload.get("category_counts", {})
            if (
                isinstance(finding_count, bool)
                or not isinstance(finding_count, int)
                or not 0 <= finding_count <= 1_000
                or not isinstance(severity_counts, dict)
                or not isinstance(category_counts, dict)
            ):
                raise ValueError("ملخص النتائج غير صالح.")
            return {
                "finding_count": finding_count,
                "severity_counts": {
                    key: value
                    for key, value in severity_counts.items()
                    if key in _SEVERITIES
                    and isinstance(value, int)
                    and not isinstance(value, bool)
                    and 0 <= value <= finding_count
                },
                "category_counts": {
                    key: value
                    for key, value in category_counts.items()
                    if key in _CATEGORIES
                    and isinstance(value, int)
                    and not isinstance(value, bool)
                    and 0 <= value <= finding_count
                },
            }
        raise ValueError("نوع إثراء النموذج غير مدعوم.")

    @staticmethod
    def _clean_model_text(value, limit):
        return redact_private_text(value).strip()[:limit]
