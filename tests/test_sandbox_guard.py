import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.sandbox_guard import (
    SANDBOX_NAME,
    SKIP_ENVIRONMENT_VARIABLE,
    ensure_sandboxed,
)


class SandboxGuardTests(unittest.TestCase):
    def test_non_windows_is_not_relaunched(self):
        result = ensure_sandboxed(platform="posix", environment={})
        self.assertEqual(result.state, "unsupported")

    def test_skip_environment_is_respected(self):
        result = ensure_sandboxed(
            platform="nt",
            environment={SKIP_ENVIRONMENT_VARIABLE: "1"},
        )
        self.assertEqual(result.state, "skipped")

    @patch("core.sandbox_guard.is_running_in_sandbox", return_value=True)
    def test_already_sandboxed_process_is_not_restarted(self, _is_sandboxed):
        result = ensure_sandboxed(platform="nt", environment={})
        self.assertEqual(result.state, "sandboxed")

    @patch("core.sandbox_guard.is_running_in_sandbox", return_value=False)
    def test_sandboxie_launch_is_explicit_and_shell_free(self, _is_sandboxed):
        with tempfile.TemporaryDirectory() as temporary:
            start = Path(temporary) / "Start.exe"
            start.write_bytes(b"test")
            calls = []

            def fake_popen(command, **kwargs):
                calls.append((command, kwargs))

            script = Path(temporary) / "main.py"
            script.write_text("", encoding="utf-8")
            result = ensure_sandboxed(
                argv=[str(script), "--safe"],
                executable="python.exe",
                start_path=start,
                platform="nt",
                popen=fake_popen,
                environment={"PATH": os.environ.get("PATH", "")},
            )
        self.assertEqual(result.state, "relaunching")
        command, kwargs = calls[0]
        self.assertEqual(command[1], "/box:{}".format(SANDBOX_NAME))
        self.assertIn("--safe", command)
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["env"]["NUBL_SANDBOX_LAUNCH_REQUESTED"], "1")

    @patch("core.sandbox_guard.is_running_in_sandbox", return_value=False)
    def test_launch_request_marker_prevents_relaunch_loop(self, _is_sandboxed):
        result = ensure_sandboxed(
            platform="nt",
            environment={"NUBL_SANDBOX_LAUNCH_REQUESTED": "1"},
        )
        self.assertEqual(result.state, "unverified")

    @patch("core.sandbox_guard.is_running_in_sandbox", return_value=False)
    def test_missing_sandboxie_does_not_attempt_to_launch(self, _is_sandboxed):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            result = ensure_sandboxed(
                platform="nt",
                start_path=Path(temporary) / "missing.exe",
                popen=lambda *args, **kwargs: calls.append((args, kwargs)),
                environment={},
            )
        self.assertEqual(result.state, "not_installed")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
