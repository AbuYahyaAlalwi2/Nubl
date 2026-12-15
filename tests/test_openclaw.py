"""اختبارات OpenClaw: النطاق، الأسرار، الموافقة المستقلّة، والتنقّل الآمن.

تُستخدم قراءة/نقل مزيفة بالكامل؛ لا يتصل أي اختبار بشبكة حقيقية.
"""

import tempfile
import threading
import unittest
from pathlib import Path

from core.nlp_orchestrator import NLPOrchestrator
from core.runner.openclaw import (
    BACKOFF_MAX_SECONDS,
    ActionRequiresApproval,
    BarrierDetected,
    FetchResult,
    MissionContext,
    OpenClawNavigator,
    OpenClawRefused,
    OutOfScopeRefused,
    SecretLeakRefused,
    assert_no_secrets,
    barrier_severity,
    detect_barrier,
    validate_fields,
)
from core.runner.plan_approval import (
    ApprovalRefused,
    ImpactKind,
    PlanApprovalGate,
    PlanStep,
    RiskLevel,
    TaskPlan,
)
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolRegistry

IN_SCOPE_URL = "https://example.com/"
ABOUT_URL = "https://example.com/about"
OUT_OF_SCOPE_URL = "https://evil.example.net/"
SECRET_TEXT = "welcome api_key=SECRETVALUE123456 end"

PAGE_HTML = (
    "<html><head><title>صفحة تجريبية</title></head><body>"
    "<h1>مرحبا</h1>"
    '<a href="/about">About us</a>'
    '<a href="https://evil.example.net/">خارجي</a>'
    '<form action="/submit" method="post">'
    '<input type="text" name="name">'
    '<button type="submit">Send</button>'
    "</form></body></html>"
)
CAPTCHA_HTML = "<html><body>Please complete the reCAPTCHA to continue</body></html>"


def make_step(
    step_id="s1",
    tool="openclaw_read_page",
    *,
    impact=ImpactKind.READ_ONLY,
    sends_data_externally=False,
    rollback="",
):
    return PlanStep(
        id=step_id,
        title="خطوة OpenClaw",
        tool=tool,
        technique_class="openclaw-read",
        risk=RiskLevel.LOW,
        impact=impact,
        expected_requests=1,
        sends_data_externally=sends_data_externally,
        rollback=rollback,
        expected_outcome="صفحة مقروءة داخل النطاق",
    )


class FakeReader:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        if url not in self.pages:
            raise AssertionError("طلب قراءة غير متوقع: " + url)
        return self.pages[url]


def page(url, *, title="صفحة", text="محتوى", links=(), html="", status_line=""):
    return FetchResult(
        url=url,
        final_url=url,
        title=title,
        text=text,
        links=tuple(links),
        html=html,
        status_line=status_line,
    )


def fake_transport(url, fields):
    return {
        "url": url,
        "status_line": "HTTP/1.1 200 OK",
        "response_sha256": "0" * 64,
        "response_bytes": 0,
        "field_names": sorted(fields),
    }


class NavigatorBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("OpenClaw Lab")
        self.db.add_asset(self.program_id, "domain", "example.com", "in_scope")
        self.gate = PlanApprovalGate(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _plan(self, steps, *, approved=True, asset="example.com"):
        plan = TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة OpenClaw",
            steps=tuple(steps),
            scope_assets=(asset,),
        )
        submitted = self.gate.submit(plan)
        if approved:
            self.gate.decide(submitted, "approved")
        return submitted

    def _navigator(self, reader, *, transport=None, stop_event=None):
        return OpenClawNavigator(
            self.db,
            approval_gate=self.gate,
            reader=reader,
            transport=transport or fake_transport,
            stop_event=stop_event,
        )


class OpenClawReadTests(NavigatorBase):
    def test_read_inside_scope_is_allowed_and_recorded(self):
        reader = FakeReader(
            {IN_SCOPE_URL: page(IN_SCOPE_URL, links=(ABOUT_URL, OUT_OF_SCOPE_URL))}
        )
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])

        result = navigator.read(
            plan, "s1", IN_SCOPE_URL, program_id=self.program_id
        )

        self.assertEqual(result["url"], IN_SCOPE_URL)
        self.assertEqual(result["impact"], "read_only")
        self.assertIn(ABOUT_URL, result["allowed_links"])
        self.assertIn(OUT_OF_SCOPE_URL, result["blocked_links"])
        self.assertEqual(result["secret_findings"], [])
        states = self.gate.step_states(plan)
        self.assertEqual(states["s1"]["state"], "completed")
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_read", actions)

    def test_read_destination_out_of_scope_is_refused(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._plan([make_step()])
        with self.assertRaises(OutOfScopeRefused):
            navigator.read(
                plan, "s1", OUT_OF_SCOPE_URL, program_id=self.program_id
            )

    def test_read_requires_approved_plan(self):
        navigator = self._navigator(FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL)}))
        plan = self._plan([make_step()], approved=False)
        with self.assertRaises(ApprovalRefused):
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

    def test_read_requires_plan(self):
        navigator = self._navigator(FakeReader({}))
        with self.assertRaises(OpenClawRefused) as ctx:
            navigator.read(None, "s1", IN_SCOPE_URL, program_id=self.program_id)
        self.assertEqual(ctx.exception.reason, "plan_required")

    def test_read_detects_and_redacts_secrets_in_page(self):
        reader = FakeReader(
            {IN_SCOPE_URL: page(IN_SCOPE_URL, text=SECRET_TEXT)}
        )
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])

        result = navigator.read(
            plan, "s1", IN_SCOPE_URL, program_id=self.program_id
        )

        self.assertGreaterEqual(len(result["secret_findings"]), 1)
        self.assertNotIn("SECRETVALUE123456", result["text"])

    def test_read_stops_when_stop_event_set(self):
        stop = threading.Event()
        stop.set()
        navigator = self._navigator(
            FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL)}), stop_event=stop
        )
        plan = self._plan([make_step()])
        with self.assertRaises(OpenClawRefused) as ctx:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)
        self.assertEqual(ctx.exception.reason, "stopped")

    def test_read_saves_evidence_when_requested(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL)})
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])
        result = navigator.read(
            plan,
            "s1",
            IN_SCOPE_URL,
            program_id=self.program_id,
            save_evidence=True,
        )
        self.assertIn("evidence_id", result)


class OpenClawCrawlTests(NavigatorBase):
    def test_crawl_follows_links_inside_scope_and_blocks_outside(self):
        reader = FakeReader(
            {
                IN_SCOPE_URL: page(IN_SCOPE_URL, links=(ABOUT_URL, OUT_OF_SCOPE_URL)),
                ABOUT_URL: page(ABOUT_URL, links=()),
            }
        )
        navigator = self._navigator(reader)
        plan = self._plan([make_step(tool="openclaw_crawl")])

        result = navigator.crawl(
            plan, "s1", IN_SCOPE_URL, program_id=self.program_id
        )

        visited = [item["url"] for item in result["pages"]]
        self.assertIn(IN_SCOPE_URL, visited)
        self.assertIn(ABOUT_URL, visited)
        self.assertNotIn(OUT_OF_SCOPE_URL, visited)
        self.assertEqual(result["pages"][0]["links_blocked"], 1)
        self.assertIsNone(result["halted"])

    def test_crawl_halts_when_start_url_out_of_scope(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._plan([make_step(tool="openclaw_crawl")])
        result = navigator.crawl(
            plan, "s1", OUT_OF_SCOPE_URL, program_id=self.program_id
        )
        self.assertEqual(result["pages_visited"], 0)
        self.assertIsNotNone(result["halted"])


class OpenClawActionTests(NavigatorBase):
    def _external_plan(self):
        return self._plan(
            [
                make_step(
                    tool="openclaw_external_action",
                    impact=ImpactKind.STATE_CHANGING,
                    sends_data_externally=True,
                )
            ]
        )

    def test_external_action_requires_independent_approval(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._external_plan()
        with self.assertRaises(ActionRequiresApproval):
            navigator.act(
                plan,
                "s1",
                "submit_form",
                "https://example.com/submit",
                program_id=self.program_id,
                fields={"name": "nubl"},
                human_approved=False,
            )

    def test_external_action_succeeds_when_approved(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._external_plan()
        result = navigator.act(
            plan,
            "s1",
            "submit_form",
            "https://example.com/submit",
            program_id=self.program_id,
            fields={"name": "nubl"},
            human_approved=True,
        )
        self.assertTrue(result["human_approved"])
        self.assertEqual(result["fields_sent"], ["name"])
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_external_action", actions)

    def test_forbidden_bypass_actions_are_refused(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._external_plan()
        for action in ("bypass_captcha", "bypass_waf", "bypass_auth"):
            with self.assertRaises(OpenClawRefused):
                navigator.act(
                    plan,
                    "s1",
                    action,
                    "https://example.com/",
                    program_id=self.program_id,
                    human_approved=True,
                )

    def test_credential_actions_are_refused(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._external_plan()
        with self.assertRaises(OpenClawRefused):
            navigator.act(
                plan,
                "s1",
                "login",
                "https://example.com/login",
                program_id=self.program_id,
                fields={"user": "a"},
                human_approved=True,
            )

    def test_sensitive_fields_are_refused(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._external_plan()
        with self.assertRaises(SecretLeakRefused):
            navigator.act(
                plan,
                "s1",
                "submit_form",
                "https://example.com/submit",
                program_id=self.program_id,
                fields={"password": "hunter2"},
                human_approved=True,
            )

    def test_plan_must_declare_external_impact(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._plan([make_step(tool="openclaw_external_action")])
        with self.assertRaises(OpenClawRefused):
            navigator.act(
                plan,
                "s1",
                "submit_form",
                "https://example.com/submit",
                program_id=self.program_id,
                human_approved=True,
            )

    def test_out_of_scope_action_is_refused(self):
        navigator = self._navigator(FakeReader({}))
        plan = self._external_plan()
        with self.assertRaises(OutOfScopeRefused):
            navigator.act(
                plan,
                "s1",
                "submit_form",
                OUT_OF_SCOPE_URL,
                program_id=self.program_id,
                human_approved=True,
            )


class BarrierTests(NavigatorBase):
    def test_content_barrier_stops_read(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=CAPTCHA_HTML)})
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])

        with self.assertRaises(BarrierDetected) as ctx:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(ctx.exception.category, "captcha")
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "stopped")
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_barrier", actions)

    def test_status_barrier_stops_read(self):
        reader = FakeReader(
            {
                IN_SCOPE_URL: page(
                    IN_SCOPE_URL, status_line="HTTP/1.1 429 Too Many Requests"
                )
            }
        )
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])
        with self.assertRaises(BarrierDetected) as ctx:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)
        self.assertEqual(ctx.exception.category, "rate_limited")

    def test_detect_barrier_returns_none_for_clean_page(self):
        self.assertIsNone(
            detect_barrier(html="<html><body>welcome home</body></html>", text="welcome")
        )

    def test_detect_barrier_reads_status_code(self):
        result = detect_barrier(status_line="HTTP/1.1 401 Unauthorized")
        self.assertEqual(result["category"], "authentication_required")
        self.assertEqual(result["source"], "status")

    def test_barrier_severity_classification(self):
        self.assertEqual(barrier_severity("rate_limited"), "recoverable")
        for category in (
            "captcha",
            "waf",
            "authentication_required",
            "access_denied",
            "blocked",
        ):
            self.assertEqual(barrier_severity(category), "hard")


class SequenceReader:
    """يعيد نتائج متتالية أو يرفع استثناءات، لتغطية مسارات التعافي الذكي."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        if not self.outcomes:
            raise AssertionError("طلب قراءة أكثر من المتوقع: " + url)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class RecordingSleeper:
    """يسجّل مدد الانتظار بدل النوم الفعلي، لتفادي إبطاء الاختبارات."""

    def __init__(self):
        self.delays = []

    def __call__(self, seconds):
        self.delays.append(seconds)


class SmartRecoveryTests(NavigatorBase):
    def _recovery_navigator(self, reader, *, max_retries=2):
        sleeper = RecordingSleeper()
        navigator = OpenClawNavigator(
            self.db,
            approval_gate=self.gate,
            reader=reader,
            transport=fake_transport,
            max_retries=max_retries,
            sleeper=sleeper,
        )
        return navigator, sleeper

    def test_transient_error_is_retried_then_succeeds(self):
        reader = SequenceReader(
            [OSError("connection reset"), page(IN_SCOPE_URL, html=PAGE_HTML)]
        )
        navigator, sleeper = self._recovery_navigator(reader)
        plan = self._plan([make_step()])

        result = navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(result["url"], IN_SCOPE_URL)
        self.assertEqual(len(reader.calls), 2)
        self.assertEqual(sleeper.delays, [1.0])
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "completed")

    def test_transient_error_exhausts_retries_and_fails(self):
        reader = SequenceReader(
            [OSError("boom-1"), OSError("boom-2"), OSError("boom-3")]
        )
        navigator, sleeper = self._recovery_navigator(reader, max_retries=2)
        plan = self._plan([make_step()])

        with self.assertRaises(OSError):
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(len(reader.calls), 3)
        self.assertEqual(sleeper.delays, [1.0, 2.0])
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "failed")

    def test_recoverable_barrier_is_retried_then_succeeds(self):
        reader = SequenceReader(
            [
                page(IN_SCOPE_URL, status_line="HTTP/1.1 429 Too Many Requests"),
                page(IN_SCOPE_URL, html=PAGE_HTML),
            ]
        )
        navigator, sleeper = self._recovery_navigator(reader)
        plan = self._plan([make_step()])

        result = navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(result["url"], IN_SCOPE_URL)
        self.assertEqual(sleeper.delays, [1.0])
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "completed")

    def test_hard_barrier_stops_immediately_without_retry(self):
        reader = SequenceReader([page(IN_SCOPE_URL, html=CAPTCHA_HTML)])
        navigator, sleeper = self._recovery_navigator(reader)
        plan = self._plan([make_step()])

        with self.assertRaises(BarrierDetected) as ctx:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(ctx.exception.category, "captcha")
        self.assertEqual(len(reader.calls), 1)
        self.assertEqual(sleeper.delays, [])
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "stopped")

    def test_recoverable_barrier_exhausts_retries_then_stops(self):
        reader = SequenceReader(
            [
                page(IN_SCOPE_URL, status_line="HTTP/1.1 429 Too Many Requests"),
                page(IN_SCOPE_URL, status_line="HTTP/1.1 429 Too Many Requests"),
                page(IN_SCOPE_URL, status_line="HTTP/1.1 429 Too Many Requests"),
            ]
        )
        navigator, sleeper = self._recovery_navigator(reader, max_retries=2)
        plan = self._plan([make_step()])

        with self.assertRaises(BarrierDetected) as ctx:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(ctx.exception.category, "rate_limited")
        self.assertEqual(sleeper.delays, [1.0, 2.0])
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "stopped")

    def test_backoff_delay_grows_then_is_capped(self):
        navigator, sleeper = self._recovery_navigator(
            SequenceReader([]), max_retries=1
        )
        navigator._backoff(1, "transient_error")
        navigator._backoff(2, "transient_error")
        navigator._backoff(10, "transient_error")
        self.assertEqual(sleeper.delays[0], 1.0)
        self.assertEqual(sleeper.delays[1], 2.0)
        self.assertEqual(sleeper.delays[2], BACKOFF_MAX_SECONDS)

    def test_stop_event_during_backoff_aborts_retries(self):
        """الإيقاف الطارئ أثناء الانتظار يمنع إعادة المحاولة التالية فوراً."""
        stop = threading.Event()

        class StoppingSleeper(RecordingSleeper):
            def __call__(self, seconds):
                super().__call__(seconds)
                stop.set()

        sleeper = StoppingSleeper()
        navigator = OpenClawNavigator(
            self.db,
            approval_gate=self.gate,
            reader=SequenceReader(
                [OSError("connection reset"), page(IN_SCOPE_URL, html=PAGE_HTML)]
            ),
            transport=fake_transport,
            max_retries=3,
            sleeper=sleeper,
            stop_event=stop,
        )
        plan = self._plan([make_step()])

        with self.assertRaises(OpenClawRefused) as context:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(context.exception.reason, "stopped")
        # القارئ استُدعي مرة واحدة فقط: لا إعادة محاولة بعد الإيقاف.
        self.assertEqual(len(navigator.reader.calls), 1)
        self.assertEqual(sleeper.delays, [1.0])


class DomIntegrationTests(NavigatorBase):
    def test_read_includes_analyzed_dom(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML)})
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])

        result = navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        dom = result["dom"]
        self.assertEqual(dom["title"], "صفحة تجريبية")
        self.assertIn("مرحبا", dom["headings"])
        self.assertIn("About us", [link["text"] for link in dom["links"]])
        self.assertGreaterEqual(len(dom["forms"]), 1)

    def test_dom_text_is_redacted(self):
        html = (
            '<html><body><a href="/x">api_key=SECRETVALUE123456</a></body></html>'
        )
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=html)})
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])

        result = navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertNotIn("SECRETVALUE123456", result["dom"]["links"][0]["text"])


class MissionContextTests(NavigatorBase):
    def test_mission_records_pages_and_audit(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML)})
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])

        mission = navigator.start_mission(self.program_id, "فحص صفحة", plan=plan)
        navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        summary = navigator.mission_summary()
        self.assertEqual(summary["mission_id"], mission.mission_id)
        self.assertIn(IN_SCOPE_URL, summary["pages_seen"])
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_mission_start", actions)

    def test_structure_change_is_detected_between_reads(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML)})
        navigator = self._navigator(reader)
        plan = self._plan([make_step()])
        navigator.start_mission(self.program_id, "فحص")

        first = navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)
        self.assertFalse(first["structure_changed"])

        reader.pages[IN_SCOPE_URL] = page(
            IN_SCOPE_URL,
            html="<html><body><h2>تصميم مختلف</h2><a href='/a'>a</a></body></html>",
        )
        second = navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)
        self.assertTrue(second["structure_changed"])
        findings = navigator.mission_summary()["findings"]
        self.assertIn("structure_changed", [item["kind"] for item in findings])

    def test_note_page_flags_changed_fingerprint(self):
        mission = MissionContext("m1", "1", "هدف")
        first = {"structure_fingerprint": "aaa", "title": "t"}
        second = {"structure_fingerprint": "bbb", "title": "t"}
        self.assertFalse(mission.note_page("u", first))
        self.assertTrue(mission.note_page("u", second))


class OpenClawClickTests(NavigatorBase):
    def _reader(self):
        return FakeReader(
            {
                IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML),
                ABOUT_URL: page(
                    ABOUT_URL, html="<html><body><h1>About</h1></body></html>"
                ),
            }
        )

    def test_click_resolves_link_by_text_and_navigates(self):
        navigator = self._navigator(self._reader())
        plan = self._plan([make_step(tool="openclaw_click_target")])

        result = navigator.click(
            plan, "s1", IN_SCOPE_URL, "About us", program_id=self.program_id
        )

        self.assertEqual(result["url"], ABOUT_URL)
        self.assertEqual(result["clicked_target"]["by"], "text")
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_click", actions)

    def test_click_target_not_found_is_refused(self):
        navigator = self._navigator(self._reader())
        plan = self._plan([make_step(tool="openclaw_click_target")])
        with self.assertRaises(OpenClawRefused) as ctx:
            navigator.click(
                plan, "s1", IN_SCOPE_URL, "غير موجود", program_id=self.program_id
            )
        self.assertEqual(ctx.exception.reason, "target_not_found")

    def test_click_out_of_scope_target_is_stopped(self):
        navigator = self._navigator(self._reader())
        plan = self._plan([make_step(tool="openclaw_click_target")])
        with self.assertRaises(OutOfScopeRefused):
            navigator.click(
                plan, "s1", IN_SCOPE_URL, "خارجي", program_id=self.program_id
            )
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "stopped")

    def test_click_requires_supported_selector(self):
        navigator = self._navigator(self._reader())
        plan = self._plan([make_step(tool="openclaw_click_target")])
        with self.assertRaises(ValueError):
            navigator.click(
                plan,
                "s1",
                IN_SCOPE_URL,
                "About us",
                program_id=self.program_id,
                by="css",
            )


class SecretGuardTests(unittest.TestCase):
    def test_sensitive_field_key_is_refused(self):
        with self.assertRaises(SecretLeakRefused):
            validate_fields({"api_key": "abcdef123456"})

    def test_secret_in_field_value_is_refused(self):
        with self.assertRaises(SecretLeakRefused):
            validate_fields({"note": SECRET_TEXT})

    def test_assert_no_secrets_accepts_clean_payload(self):
        assert_no_secrets({"name": "nubl", "page": "welcome"})


class OpenClawOrchestratorTests(NavigatorBase):
    def setUp(self):
        super().setUp()
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def _orchestrator(
        self,
        *,
        approved=True,
        approvals=None,
        navigator=None,
        stop_event=None,
    ):
        recorder = approvals if approvals is not None else []

        def approval(action, scope, reason):
            recorder.append(action)
            return approved

        return Orchestrator(
            self.db,
            self.registry,
            stop_event or threading.Event(),
            human_approval=approval,
            openclaw_runner=navigator,
        )

    def _navigator(self, reader=None, transport=None, stop_event=None):
        return OpenClawNavigator(
            self.db,
            approval_gate=self.gate,
            reader=reader or FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL)}),
            transport=transport or fake_transport,
            stop_event=stop_event,
        )

    def test_requires_configured_runner(self):
        orchestrator = self._orchestrator(navigator=None)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "قراءة")
        plan = self._plan([make_step()])
        with self.assertRaises(PermissionError):
            orchestrator.execute_openclaw_read(
                run_id,
                plan,
                "s1",
                {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "url": IN_SCOPE_URL,
                },
                "example.com",
            )

    def test_read_runs_without_human_approval(self):
        approvals = []
        orchestrator = self._orchestrator(
            approvals=approvals, navigator=self._navigator()
        )
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "قراءة")
        plan = self._plan([make_step()])
        result = orchestrator.execute_openclaw_read(
            run_id,
            plan,
            "s1",
            {
                "program_id": self.program_id,
                "asset": "example.com",
                "url": IN_SCOPE_URL,
            },
            "example.com",
        )
        self.assertEqual(result["url"], IN_SCOPE_URL)
        self.assertEqual(approvals, [])
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_run", actions)

    def test_read_out_of_scope_is_refused(self):
        orchestrator = self._orchestrator(navigator=self._navigator())
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "قراءة")
        plan = self._plan([make_step()])
        with self.assertRaises(PermissionError):
            orchestrator.execute_openclaw_read(
                run_id,
                plan,
                "s1",
                {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "url": OUT_OF_SCOPE_URL,
                },
                "example.com",
            )

    def test_unregistered_asset_is_refused(self):
        orchestrator = self._orchestrator(navigator=self._navigator())
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "قراءة")
        plan = self._plan([make_step()], asset="unregistered.test")
        with self.assertRaises(PermissionError):
            orchestrator.execute_openclaw_read(
                run_id,
                plan,
                "s1",
                {
                    "program_id": self.program_id,
                    "asset": "unregistered.test",
                    "url": "https://unregistered.test/",
                },
                "unregistered.test",
            )

    def test_external_action_requires_independent_approval(self):
        orchestrator = self._orchestrator(
            approved=False, navigator=self._navigator()
        )
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "إجراء")
        plan = self._plan(
            [
                make_step(
                    tool="openclaw_external_action",
                    impact=ImpactKind.STATE_CHANGING,
                    sends_data_externally=True,
                )
            ]
        )
        with self.assertRaises(PermissionError):
            orchestrator.execute_openclaw_action(
                run_id,
                plan,
                "s1",
                {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "url": "https://example.com/submit",
                    "action": "submit_form",
                    "fields": {"name": "nubl"},
                },
                "example.com",
            )

    def test_external_action_runs_when_approved(self):
        approvals = []
        orchestrator = self._orchestrator(
            approvals=approvals, navigator=self._navigator()
        )
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "إجراء")
        plan = self._plan(
            [
                make_step(
                    tool="openclaw_external_action",
                    impact=ImpactKind.STATE_CHANGING,
                    sends_data_externally=True,
                )
            ]
        )
        result = orchestrator.execute_openclaw_action(
            run_id,
            plan,
            "s1",
            {
                "program_id": self.program_id,
                "asset": "example.com",
                "url": "https://example.com/submit",
                "action": "submit_form",
                "fields": {"name": "nubl"},
            },
            "example.com",
        )
        self.assertTrue(result["human_approved"])
        self.assertIn("openclaw_external", approvals)

    def test_read_respects_stop_event(self):
        stop = threading.Event()
        stop.set()
        orchestrator = self._orchestrator(
            navigator=self._navigator(), stop_event=stop
        )
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "قراءة")
        plan = self._plan([make_step()])
        with self.assertRaises(RuntimeError):
            orchestrator.execute_openclaw_read(
                run_id,
                plan,
                "s1",
                {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "url": IN_SCOPE_URL,
                },
                "example.com",
            )


class OpenClawNlpRoutingTests(NavigatorBase):
    def setUp(self):
        super().setUp()
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def _orchestrator(self):
        navigator = OpenClawNavigator(
            self.db,
            approval_gate=self.gate,
            reader=FakeReader(
                {
                    IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML),
                    ABOUT_URL: page(ABOUT_URL, html=PAGE_HTML),
                }
            ),
            transport=fake_transport,
        )
        return Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda *args: True,
            openclaw_runner=navigator,
        )

    def test_prepare_accepts_openclaw_read_tool(self):
        nlp = NLPOrchestrator()
        prepared, rejected = nlp.prepare_tool_calls(
            [
                {
                    "name": "openclaw_read_page",
                    "arguments": {
                        "program_id": self.program_id,
                        "asset": "example.com",
                        "url": IN_SCOPE_URL,
                    },
                }
            ],
            self.registry,
        )
        self.assertEqual(rejected, [])
        self.assertEqual(prepared[0]["name"], "openclaw_read_page")

    def test_prepare_rejects_tier3_tool_via_chat(self):
        nlp = NLPOrchestrator()
        prepared, rejected = nlp.prepare_tool_calls(
            [
                {
                    "name": "probe_http_options",
                    "arguments": {"program_id": self.program_id, "asset": "example.com"},
                }
            ],
            self.registry,
        )
        self.assertEqual(prepared, [])
        self.assertEqual(len(rejected), 1)

    def test_execute_approved_routes_openclaw_read(self):
        orchestrator = self._orchestrator()
        nlp = NLPOrchestrator()
        plan = self._plan([make_step()])
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "قراءة")
        prepared, _ = nlp.prepare_tool_calls(
            [
                {
                    "name": "openclaw_read_page",
                    "arguments": {
                        "program_id": self.program_id,
                        "asset": "example.com",
                        "url": IN_SCOPE_URL,
                    },
                }
            ],
            self.registry,
        )
        results = nlp.execute_approved(
            run_id,
            prepared,
            orchestrator,
            approved=True,
            plan=plan,
        )
        self.assertIn("result", results[0])
        self.assertEqual(results[0]["result"]["url"], IN_SCOPE_URL)

    def test_execute_approved_routes_openclaw_crawl(self):
        orchestrator = self._orchestrator()
        nlp = NLPOrchestrator()
        plan = self._plan([make_step(tool="openclaw_crawl")])
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "تنقّل")
        prepared, _ = nlp.prepare_tool_calls(
            [
                {
                    "name": "openclaw_crawl",
                    "arguments": {
                        "program_id": self.program_id,
                        "asset": "example.com",
                        "start_url": IN_SCOPE_URL,
                        "max_pages": 3,
                    },
                }
            ],
            self.registry,
        )
        results = nlp.execute_approved(
            run_id,
            prepared,
            orchestrator,
            approved=True,
            plan=plan,
        )
        self.assertIn("result", results[0])
        self.assertEqual(results[0]["result"]["pages_visited"], 1)

    def test_execute_approved_routes_openclaw_click(self):
        orchestrator = self._orchestrator()
        nlp = NLPOrchestrator()
        plan = self._plan([make_step(tool="openclaw_click_target")])
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "نقر")
        prepared, rejected = nlp.prepare_tool_calls(
            [
                {
                    "name": "openclaw_click_target",
                    "arguments": {
                        "program_id": self.program_id,
                        "asset": "example.com",
                        "url": IN_SCOPE_URL,
                        "target": "About us",
                    },
                }
            ],
            self.registry,
        )
        self.assertEqual(rejected, [])
        results = nlp.execute_approved(
            run_id,
            prepared,
            orchestrator,
            approved=True,
            plan=plan,
        )
        self.assertIn("result", results[0])
        self.assertEqual(results[0]["result"]["url"], ABOUT_URL)
        self.assertEqual(results[0]["result"]["clicked_target"]["by"], "text")


class OpenClawRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_openclaw_tools_registered_with_permissions(self):
        definitions = {
            definition.name: definition
            for definition in self.registry.definitions()
        }
        self.assertEqual(
            definitions["openclaw_read_page"].permission_level, "openclaw_read"
        )
        self.assertEqual(
            definitions["openclaw_crawl"].permission_level, "openclaw_read"
        )
        self.assertEqual(
            definitions["openclaw_click_target"].permission_level,
            "openclaw_read",
        )
        self.assertEqual(
            definitions["openclaw_external_action"].permission_level,
            "openclaw_external",
        )

    def test_direct_execution_requires_orchestrator(self):
        with self.assertRaises(PermissionError):
            self.registry.execute(
                "openclaw_read_page",
                {"program_id": 1, "asset": "example.com"},
                threading.Event(),
            )


if __name__ == "__main__":
    unittest.main()
