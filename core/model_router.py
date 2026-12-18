import json
from dataclasses import dataclass, field


PROVIDERS = ("Claude", "DeepSeek", "Gemini", "OpenAI", "OpenRouter", "Ollama")
TASK_TYPES = (
    "policy_analysis",
    "evidence_summary",
    "hypothesis_suggestions",
    "report_drafts",
    "general_chat",
)


@dataclass(frozen=True)
class ProviderConfig:
    provider: str
    model: str
    enabled: bool
    allowed_tasks: frozenset
    api_key: str = field(default="", repr=False)


@dataclass(frozen=True)
class ModelRoute:
    task_type: str
    provider: str
    model: str
    api_key: str = field(default="", repr=False)


class ModelRouter:
    LOCAL_FIRST_LENGTH = 8000

    TASK_PREFERENCES = {
        "policy_analysis": ("Ollama", "Claude", "DeepSeek", "OpenRouter", "OpenAI", "Gemini"),
        "evidence_summary": ("Ollama", "Claude", "DeepSeek", "OpenRouter", "OpenAI", "Gemini"),
        "hypothesis_suggestions": ("DeepSeek", "Claude", "OpenRouter", "OpenAI", "Gemini", "Ollama"),
        "report_drafts": ("Claude", "DeepSeek", "OpenRouter", "OpenAI", "Gemini", "Ollama"),
        "general_chat": ("Ollama", "Claude", "OpenRouter", "DeepSeek", "OpenAI", "Gemini"),
    }

    @staticmethod
    def classify_task(command):
        normalized = " ".join(command.casefold().split())
        if any(
            term in normalized
            for term in ("تقرير", "مسودة", "report", "draft")
        ):
            return "report_drafts"
        if any(
            term in normalized
            for term in ("فرضية", "فرضيات", "hypothesis", "hypotheses")
        ):
            return "hypothesis_suggestions"
        if any(
            term in normalized
            for term in ("الأدلة", "الادلة", "دليل", "evidence", "لخص", "summarize")
        ):
            return "evidence_summary"
        if any(
            term in normalized
            for term in ("سياسة", "السياسة", "policy", "فرز", "triage")
        ):
            return "policy_analysis"
        return "general_chat"

    @staticmethod
    def _allowed_tasks(value):
        if isinstance(value, str):
            try:
                decoded = json.loads(value)
            except json.JSONDecodeError:
                decoded = value.split(",")
            value = decoded
        if isinstance(value, (tuple, list, set, frozenset)):
            return frozenset(item for item in value if isinstance(item, str))
        return frozenset()

    def resolve(self, command, settings, credential_getter):
        task_type = self.classify_task(command)
        configs = {}
        for provider in PROVIDERS:
            prefix = "providers/{}".format(provider.lower())
            enabled = settings.value(prefix + "/enabled", False, type=bool)
            model = settings.value(prefix + "/model", "", type=str).strip()
            allowed = self._allowed_tasks(settings.value(prefix + "/tasks", []))
            if not enabled or not model or task_type not in allowed:
                continue
            configs[provider] = ProviderConfig(
                provider=provider,
                model=model,
                enabled=True,
                allowed_tasks=allowed,
            )

        preferred_provider = settings.value("providers/provider", "", type=str)
        prefer_local = len(command) >= self.LOCAL_FIRST_LENGTH
        return self.route(
            task_type,
            configs,
            preferred_provider=preferred_provider,
            prefer_local=prefer_local,
            credential_getter=credential_getter,
        )

    def route(
        self,
        task_type,
        configs,
        preferred_provider="",
        prefer_local=False,
        credential_getter=None,
    ):
        if task_type not in TASK_TYPES:
            raise ValueError("نوع مهمة AI غير مدعوم.")

        preferences = list(self.TASK_PREFERENCES[task_type])
        if preferred_provider in PROVIDERS:
            if task_type == "general_chat":
                if preferred_provider in preferences:
                    preferences.remove(preferred_provider)
                preferences.insert(0, preferred_provider)
            elif preferences[0] != preferred_provider:
                preferences.remove(preferred_provider)
                preferences.insert(
                    1,
                    preferred_provider,
                )
        if prefer_local:
            preferences.remove("Ollama")
            preferences.insert(0, "Ollama")

        for provider in preferences:
            config = configs.get(provider)
            if (
                config is None
                or not config.enabled
                or not config.model.strip()
                or task_type not in config.allowed_tasks
            ):
                continue
            api_key = config.api_key
            if provider != "Ollama" and not api_key and credential_getter:
                api_key = credential_getter(provider) or ""
            if provider != "Ollama" and not api_key:
                continue
            return ModelRoute(
                task_type=task_type,
                provider=provider,
                model=config.model,
                api_key=api_key,
            )
        return None
