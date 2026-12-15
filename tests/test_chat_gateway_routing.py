import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication, QPushButton

from ai_gateway import GatewayResponse
from main import NublWindow
from storage import Database
from workspace import ConversationPage, ConversationWorker, StaticJavaScriptPage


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


class ChatGatewayRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.conversation_id = self.db.create_conversation()

    def tearDown(self):
        self.temp.cleanup()

    def test_chat_uses_configured_allowed_local_model_and_records_route(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-test",
                "providers/ollama/tasks": ["general_chat"],
            }
        )
        response = GatewayResponse(text="إجابة محلية", tool_calls=[], raw={})
        worker = ConversationWorker(
            self.db,
            self.conversation_id,
            "مرحبا",
            threading.Event(),
        )
        activity_states = []
        worker.signals.activity.connect(activity_states.append)
        with (
            patch("PySide6.QtCore.QSettings", return_value=settings),
            patch("workspace.is_local_command", return_value=False),
            patch("workspace.AIGateway") as gateway_class,
        ):
            gateway_class.return_value.chat.return_value = response
            answer = worker._run_command()

        self.assertEqual(answer, "إجابة محلية")
        self.assertEqual(activity_states, ["thinking", "analyzing", "success"])
        gateway_class.assert_called_once_with("Ollama", "local-test", "")
        run = self.db.runs()[0]
        self.assertEqual(run["task_type"], "general_chat")
        self.assertEqual(run["provider"], "Ollama")
        self.assertEqual(run["model"], "local-test")
        self.assertEqual(run["status"], "completed")

    def test_unapproved_task_is_not_sent_to_a_provider(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-test",
                "providers/ollama/tasks": ["policy_analysis"],
            }
        )
        with (
            patch("PySide6.QtCore.QSettings", return_value=settings),
            patch("workspace.is_local_command", return_value=False),
            patch("workspace.AIGateway") as gateway_class,
        ):
            answer = ConversationWorker(
                self.db,
                self.conversation_id,
                "مرحبا",
                threading.Event(),
            )._run_command()

        self.assertIn("لم يُرسل الأمر", answer)
        gateway_class.assert_not_called()
        self.assertEqual(self.db.runs(), [])

    def test_local_analysis_emits_analysis_then_success(self):
        worker = ConversationWorker(
            self.db,
            self.conversation_id,
            "حلل البيانات المحلية",
            threading.Event(),
        )
        activity_states = []
        worker.signals.activity.connect(activity_states.append)
        with (
            patch("workspace.is_local_command", return_value=True),
            patch("workspace.run_local_command", return_value="اكتمل التحليل"),
        ):
            answer = worker._run_command()

        self.assertEqual(answer, "اكتمل التحليل")
        self.assertEqual(activity_states, ["analyzing", "success"])

    def test_model_failure_emits_error_without_success(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-test",
                "providers/ollama/tasks": ["general_chat"],
            }
        )
        worker = ConversationWorker(
            self.db,
            self.conversation_id,
            "مرحبا",
            threading.Event(),
        )
        activity_states = []
        worker.signals.activity.connect(activity_states.append)
        with (
            patch("PySide6.QtCore.QSettings", return_value=settings),
            patch("workspace.is_local_command", return_value=False),
            patch("workspace.AIGateway") as gateway_class,
        ):
            gateway_class.return_value.chat.side_effect = RuntimeError(
                "provider unavailable"
            )
            with self.assertRaisesRegex(RuntimeError, "provider unavailable"):
                worker._run_command()

        self.assertEqual(activity_states, ["thinking", "error"])
        self.assertEqual(self.db.runs()[0]["status"], "failed")

    def test_invalid_model_tool_call_is_reported_without_success(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-test",
                "providers/ollama/tasks": ["general_chat"],
            }
        )
        response = GatewayResponse(
            text="لم أتمكن من تجهيز الأداة.",
            tool_calls=[None],
            raw={},
        )
        worker = ConversationWorker(
            self.db,
            self.conversation_id,
            "نفذ هذا الأمر",
            threading.Event(),
        )
        activity_states = []
        worker.signals.activity.connect(activity_states.append)
        with (
            patch("PySide6.QtCore.QSettings", return_value=settings),
            patch("workspace.is_local_command", return_value=False),
            patch("workspace.AIGateway") as gateway_class,
        ):
            gateway_class.return_value.chat.return_value = response
            answer = worker._run_command()

        self.assertIn("استدعاء غير صالح", answer)
        self.assertEqual(activity_states, ["thinking", "analyzing", "error"])
        self.assertEqual(self.db.runs()[0]["status"], "failed")

    def test_model_tool_call_waits_for_confirmation_then_is_audited(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-test",
                "providers/ollama/tasks": ["general_chat"],
            }
        )
        response = GatewayResponse(
            text="سأعرض البرامج المحفوظة.",
            tool_calls=[{
                "name": "list_saved_programs",
                "arguments": {},
            }],
            raw={},
        )

        def approve(request):
            request["approved"] = True
            request["event"].set()

        worker = ConversationWorker(
            self.db,
            self.conversation_id,
            "اعرض البرامج المحفوظة",
            threading.Event(),
        )
        activity_states = []
        worker.signals.activity.connect(activity_states.append)
        worker.signals.tool_approval_requested.connect(approve)
        with (
            patch("PySide6.QtCore.QSettings", return_value=settings),
            patch("workspace.is_local_command", return_value=False),
            patch("workspace.AIGateway") as gateway_class,
        ):
            gateway_class.return_value.chat.return_value = response
            answer = worker._run_command()

        self.assertIn("نتائج الأدوات", answer)
        self.assertEqual(
            activity_states,
            ["thinking", "analyzing", "waiting_approval", "executing", "success"],
        )
        self.assertEqual(self.db.runs()[0]["status"], "completed")
        self.assertTrue(any(
            item["action"] == "human_tool_approval"
            for item in self.db.audit_entries(limit=10)
        ))
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_rejected_tool_request_never_emits_execution_or_success(self):
        settings = Settings(
            {
                "providers/provider": "Ollama",
                "providers/ollama/enabled": True,
                "providers/ollama/model": "local-test",
                "providers/ollama/tasks": ["general_chat"],
            }
        )
        response = GatewayResponse(
            text="سأعرض البرامج المحفوظة.",
            tool_calls=[{
                "name": "list_saved_programs",
                "arguments": {},
            }],
            raw={},
        )

        def reject(request):
            request["approved"] = False
            request["event"].set()

        worker = ConversationWorker(
            self.db,
            self.conversation_id,
            "اعرض البرامج المحفوظة",
            threading.Event(),
        )
        activity_states = []
        worker.signals.activity.connect(activity_states.append)
        worker.signals.tool_approval_requested.connect(reject)
        with (
            patch("PySide6.QtCore.QSettings", return_value=settings),
            patch("workspace.is_local_command", return_value=False),
            patch("workspace.AIGateway") as gateway_class,
        ):
            gateway_class.return_value.chat.return_value = response
            answer = worker._run_command()

        self.assertIn("رُفض الطلب", answer)
        self.assertEqual(
            activity_states,
            ["thinking", "analyzing", "waiting_approval", "idle"],
        )
        self.assertEqual(self.db.runs()[0]["status"], "cancelled")

    def test_chat_page_offers_supported_local_actions(self):
        page = ConversationPage(self.db, lambda _index: None)
        labels = {
            button.text()
            for button in page.findChildren(QPushButton)
        }

        self.assertIn("البرامج", labels)
        self.assertIn("النتائج المحجورة", labels)
        self.assertIn("خطة مراجعة محلية", labels)
        self.assertIn("استيراد HAR/JS", labels)
        self.assertIn("فحص آمن", labels)
        self.assertIn("إضافة برنامج", labels)

    def test_chat_task_progress_exposes_states(self):
        page = ConversationPage(self.db, lambda _index: None)
        page.handle_worker_activity("thinking")
        self.assertEqual(page.activity_indicator.state, "thinking")
        self.assertEqual(page.activity_state_label.text(), "يفكر")
        page.handle_worker_activity("waiting_approval")
        self.assertEqual(page.activity_indicator.state, "waiting_approval")
        page.set_task_progress(45, "AwaitingApproval")
        self.assertEqual(page.progress.maximum(), 100)
        self.assertEqual(page.progress.value(), 45)
        self.assertIn("45%", page.task_progress_label.text())
        page.set_task_progress(100, "Completed")
        self.assertIn("Completed", page.task_progress_label.text())

    def test_application_opens_chat_first_with_collapsed_sidebar(self):
        window = NublWindow(database=self.db)

        self.assertEqual(window.pages.currentIndex(), 0)
        self.assertTrue(window.sidebar_collapsed)
        self.assertTrue(window.page_buttons[1].isHidden())

        window.toggle_sidebar()

        self.assertFalse(window.sidebar_collapsed)
        self.assertTrue(window.page_buttons[1].isHidden())
        window.advanced_toggle.click()
        self.assertFalse(window.page_buttons[1].isHidden())
        window.close()

    def test_editing_approval_cancels_old_plan_and_requires_resubmission(self):
        page = ConversationPage(self.db, lambda _index: None)
        approval_event = threading.Event()
        request = {
            "calls": [{
                "name": "list_saved_programs",
                "description": "عرض البرامج المحلية",
                "arguments": {},
            }],
            "approved": False,
            "event": approval_event,
            "user_command": "اعرض البرامج",
        }

        page.request_tool_approval(request)
        self.assertIn("الطلبات إلى الأهداف: 0", page.approval_text.text())

        page.modify_tools_button.click()

        self.assertTrue(approval_event.is_set())
        self.assertFalse(request["approved"])
        self.assertEqual(page.input.toPlainText(), "اعرض البرامج")
        self.assertIn("موافقة جديدة", page.status.text())

    def test_chat_confirmation_card_cancels_pending_local_tools(self):
        page = ConversationPage(self.db, lambda _index: None)
        pending = {
            "calls": [{
                "name": "list_saved_programs",
                "description": "قراءة البرامج المحلية",
                "arguments": {},
            }],
            "approved": False,
            "event": threading.Event(),
        }

        page.request_tool_approval(pending)
        self.assertFalse(page.approval_card.isHidden())
        page.cancel_tools_button.click()

        self.assertTrue(pending["event"].is_set())
        self.assertFalse(pending["approved"])
        self.assertTrue(page.approval_card.isHidden())
        page.close()

    def test_chat_confirmation_card_approves_local_tools(self):
        page = ConversationPage(self.db, lambda _index: None)
        pending = {
            "calls": [{
                "name": "list_saved_programs",
                "description": "قراءة البرامج المحلية",
                "arguments": {},
            }],
            "approved": False,
            "event": threading.Event(),
        }

        page.request_tool_approval(pending)
        self.assertFalse(page.approval_card.isHidden())
        page.approve_tools_button.click()

        self.assertTrue(pending["event"].is_set())
        self.assertTrue(pending["approved"])
        self.assertTrue(page.approval_card.isHidden())
        self.assertFalse(page.progress.isHidden())
        page.close()

    def test_javascript_analysis_program_selector_refreshes(self):
        page = StaticJavaScriptPage(self.db)
        first_id = self.db.add_program("First program")
        page.refresh()
        first_index = page.program.findData(first_id)
        self.assertGreaterEqual(first_index, 0)
        page.program.setCurrentIndex(first_index)

        self.db.add_program("Second program")
        page.refresh()

        self.assertEqual(page.program.currentData(), first_id)
        self.assertGreaterEqual(page.program.findText("Second program"), 0)
        page.close()

    def test_quick_command_submits_local_command_on_conversation_page(self):
        self.db.add_program("Quick Program")
        page = ConversationPage(self.db, lambda _index: None)
        with patch.object(page, "send_message") as send_mock:
            page._submit_quick_command("اعرض البرامج")
        self.assertEqual(page.input.toPlainText(), "اعرض البرامج")
        send_mock.assert_called_once()
        page.close()


if __name__ == "__main__":
    unittest.main()
