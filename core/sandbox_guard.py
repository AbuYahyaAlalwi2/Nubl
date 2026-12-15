import ctypes
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


DEFAULT_SANDBOXIE_START = Path(
    r"C:\Program Files\Sandboxie-Plus\Start.exe"
)
SANDBOX_NAME = "Nubl_Isolated"
SKIP_ENVIRONMENT_VARIABLE = "NUBL_SKIP_SANDBOXIE"


@dataclass(frozen=True)
class SandboxStatus:
    state: str
    message: str


def is_running_in_sandbox():
    if os.name != "nt":
        return False
    if os.environ.get("SBIE_BOXED"):
        return True
    try:
        return bool(
            ctypes.windll.kernel32.GetModuleHandleW("SbieDll.dll")
        )
    except (AttributeError, OSError):
        return False


def _application_command(argv=None, executable=None):
    argv = list(sys.argv if argv is None else argv)
    executable = sys.executable if executable is None else str(executable)
    if getattr(sys, "frozen", False):
        return [executable] + argv[1:]
    script = Path(argv[0]).resolve()
    return [executable, str(script)] + argv[1:]


def ensure_sandboxed(
    argv=None,
    executable=None,
    start_path=None,
    platform=None,
    popen=None,
    environment=None,
):
    platform = os.name if platform is None else platform
    if platform != "nt":
        return SandboxStatus("unsupported", "Sandboxie متاح على Windows فقط.")
    if environment is None:
        environment = os.environ
    if environment.get(SKIP_ENVIRONMENT_VARIABLE) == "1":
        return SandboxStatus("skipped", "تم تجاوز تشغيل Sandboxie بطلب صريح.")
    if is_running_in_sandbox():
        return SandboxStatus("sandboxed", "يعمل التطبيق داخل Sandboxie.")
    if environment.get("NUBL_SANDBOX_LAUNCH_REQUESTED") == "1":
        return SandboxStatus(
            "unverified",
            "طُلب العزل عند التشغيل، لكن تعذر التحقق من Sandboxie.",
        )

    start_path = Path(start_path or DEFAULT_SANDBOXIE_START)
    if not start_path.is_file():
        return SandboxStatus(
            "not_installed",
            "Sandboxie-Plus غير موجود؛ يعمل التطبيق دون عزل Sandboxie.",
        )

    command = [
        str(start_path),
        "/box:{}".format(SANDBOX_NAME),
    ] + _application_command(argv, executable)
    child_environment = dict(environment)
    child_environment["NUBL_SANDBOX_LAUNCH_REQUESTED"] = "1"
    try:
        launch = popen or subprocess.Popen
        launch(
            command,
            cwd=str(Path.cwd()),
            env=child_environment,
            close_fds=True,
            shell=False,
        )
    except OSError as error:
        return SandboxStatus(
            "launch_failed",
            "تعذر تشغيل Sandboxie: {}".format(error),
        )
    return SandboxStatus("relaunching", "يجري إعادة تشغيل التطبيق داخل Sandboxie.")
