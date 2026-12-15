import unittest

from core.model_router import ModelRouter, ProviderConfig


class Settings:
    def __init__(self, values):
        self.values = values

    def value(self, key, default=None, type=None):
        value = self.values.get(key, default)
        if type is bool:
            return value is True or str(value).lower() in {"1", "true", "yes"}
        if type is str:
            return str(value)
        return value


class ModelRouterTests(unittest.TestCase):
    def setUp(self):
        self.router = ModelRouter()

    def config(self, provider, tasks, api_key=""):
        return ProviderConfig(
            provider=provider,
            model="test-model",
            enabled=True,
            allowed_tasks=frozenset(tasks),
            api_key=api_key,
        )

    def test_local_analysis_prefers_ollama(self):
        route = self.router.route(
            "policy_analysis",
            {
                "Ollama": self.config("Ollama", {"policy_analysis"}),
                "Claude": self.config("Claude", {"policy_analysis"}, "secret"),
            },
        )
        self.assertEqual(route.provider, "Ollama")

    def test_deep_analysis_and_reports_prefer_cloud_models(self):
        configs = {
            "Ollama": self.config(
                "Ollama",
                {"hypothesis_suggestions", "report_drafts"},
            ),
            "DeepSeek": self.config(
                "DeepSeek",
                {"hypothesis_suggestions", "report_drafts"},
                "secret",
            ),
            "Claude": self.config(
                "Claude",
                {"hypothesis_suggestions", "report_drafts"},
                "secret",
            ),
        }
        hypothesis = self.router.route("hypothesis_suggestions", configs)
        report = self.router.route("report_drafts", configs)
        self.assertEqual(hypothesis.provider, "DeepSeek")
        self.assertEqual(report.provider, "Claude")

    def test_user_selected_provider_is_preferred_for_general_chat(self):
        configs = {
            "Ollama": self.config("Ollama", {"general_chat"}),
            "OpenAI": self.config("OpenAI", {"general_chat"}, "secret"),
        }
        route = self.router.route(
            "general_chat",
            configs,
            preferred_provider="OpenAI",
        )
        self.assertEqual(route.provider, "OpenAI")

    def test_task_specific_primary_precedes_selected_provider(self):
        configs = {
            "Claude": self.config("Claude", {"report_drafts"}, "claude-key"),
            "DeepSeek": self.config(
                "DeepSeek",
                {"report_drafts"},
                "deepseek-key",
            ),
            "OpenAI": self.config("OpenAI", {"report_drafts"}, "openai-key"),
        }
        route = self.router.route(
            "report_drafts",
            configs,
            preferred_provider="OpenAI",
        )
        self.assertEqual(route.provider, "Claude")

    def test_long_text_prefers_ollama_before_cloud(self):
        configs = {
            "Ollama": self.config("Ollama", {"general_chat"}),
            "Claude": self.config("Claude", {"general_chat"}, "secret"),
        }
        route = self.router.route(
            "general_chat",
            configs,
            preferred_provider="Claude",
            prefer_local=True,
        )
        self.assertEqual(route.provider, "Ollama")

    def test_disabled_or_disallowed_provider_is_never_selected(self):
        config = ProviderConfig(
            provider="Ollama",
            model="test-model",
            enabled=False,
            allowed_tasks=frozenset({"policy_analysis"}),
        )
        route = self.router.route("policy_analysis", {"Ollama": config})
        self.assertIsNone(route)
        route = self.router.route(
            "policy_analysis",
            {"Ollama": self.config("Ollama", {"general_chat"})},
        )
        self.assertIsNone(route)

    def test_cloud_provider_requires_a_saved_credential(self):
        settings = Settings(
            {
                "providers/provider": "Claude",
                "providers/claude/enabled": True,
                "providers/claude/model": "test-model",
                "providers/claude/tasks": ["report_drafts"],
            }
        )
        route = self.router.resolve(
            "اكتب تقريراً",
            settings,
            lambda _provider: "",
        )
        self.assertIsNone(route)

    def test_allowed_tasks_can_be_loaded_from_json_settings(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-model",
                "providers/ollama/tasks": '["policy_analysis"]',
            }
        )
        route = self.router.resolve(
            "حلل سياسة",
            settings,
            lambda _provider: "",
        )
        self.assertEqual(route.provider, "Ollama")

    def test_long_prompt_resolves_to_local_model_before_reading_cloud_key(self):
        settings = Settings(
            {
                "providers/provider": "Claude",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-model",
                "providers/ollama/tasks": ["general_chat"],
                "providers/claude/enabled": True,
                "providers/claude/model": "cloud-model",
                "providers/claude/tasks": ["general_chat"],
            }
        )
        command = "حلل هذا النص " + ("x" * self.router.LOCAL_FIRST_LENGTH)
        route = self.router.resolve(
            command,
            settings,
            lambda _provider: self.fail("long prompts should prefer Ollama"),
        )
        self.assertEqual(route.provider, "Ollama")

    def test_resolve_uses_configured_task_permissions(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-model",
                "providers/ollama/tasks": ["policy_analysis"],
                "providers/claude/enabled": True,
                "providers/claude/model": "cloud-model",
                "providers/claude/tasks": ["policy_analysis"],
            }
        )
        route = self.router.resolve(
            "حلل نص السياسة",
            settings,
            lambda _provider: self.fail("Ollama must not read cloud credentials"),
        )
        self.assertEqual(route.task_type, "policy_analysis")
        self.assertEqual(route.provider, "Ollama")

    def test_task_classification_is_deterministic(self):
        self.assertEqual(
            self.router.classify_task("اقترح فرضيات"),
            "hypothesis_suggestions",
        )
        self.assertEqual(
            self.router.classify_task("لخص الأدلة"),
            "evidence_summary",
        )
        self.assertEqual(
            self.router.classify_task("اكتب تقريراً"),
            "report_drafts",
        )
        self.assertEqual(
            self.router.classify_task("مرحبا"),
            "general_chat",
        )

    def test_unknown_task_is_rejected(self):
        with self.assertRaises(ValueError):
            self.router.route("shell", {})


if __name__ == "__main__":
    unittest.main()
