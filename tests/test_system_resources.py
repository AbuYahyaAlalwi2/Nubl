from __future__ import annotations

import os
from ctypes import wintypes
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from nubl.core import system_resources as resources

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


def test_memory_stats_clamps_percentage():
    stats = resources.MemoryStats(total_bytes=100, available_bytes=20, used_bytes=80)
    assert stats.used_percent == 80.0


def test_collect_linux_snapshot_is_bounded_and_sorted():
    with patch.object(resources.platform, "system", return_value="Linux"), \
         patch.object(resources, "_linux_memory", return_value=resources.MemoryStats(1000, 400, 600)), \
         patch.object(resources, "_linux_processes", return_value=[
             resources.ProcessInfo(2, "big", 20), resources.ProcessInfo(1, "small", 10),
         ]) as processes:
        snapshot = resources.collect_snapshot(limit=2)
    processes.assert_called_once_with(2)
    assert snapshot.backend == "linux-procfs"
    assert snapshot.memory.used_percent == 60.0
    assert [item.pid for item in snapshot.processes] == [2, 1]
    assert snapshot.warning is None


def test_collect_rejects_unbounded_process_limit():
    with pytest.raises(ValueError):
        resources.collect_snapshot(limit=resources.MAX_PROCESSES + 1)
    with pytest.raises(ValueError):
        resources.collect_snapshot(limit=0)


def test_windows_process_collection_uses_system_apis_and_numeric_values():
    class FakeFunction:
        def __init__(self, callback):
            self.callback = callback

        def __call__(self, *args):
            return self.callback(*args)

    class FakeKernel:
        def __init__(self):
            self.OpenProcess = FakeFunction(lambda access, inherit, pid: 123 if pid == 42 else 0)
            self.CloseHandle = FakeFunction(lambda handle: 1)
            self.QueryFullProcessImageNameW = FakeFunction(self.query_name)

        @staticmethod
        def query_name(handle, flags, buffer, length):
            buffer.value = r"C:\Windows\System32\good.exe"
            length._obj.value = len(buffer.value)
            return 1

    class FakePsapi:
        def __init__(self):
            self.EnumProcesses = FakeFunction(self.enum_processes)
            self.GetProcessMemoryInfo = FakeFunction(self.memory_info)

        @staticmethod
        def enum_processes(buffer, size, returned):
            buffer[0] = 42
            returned._obj.value = resources.ctypes.sizeof(resources.ctypes.c_ulong)
            return 1

        @staticmethod
        def memory_info(handle, counters, size):
            counters._obj.WorkingSetSize = 2 * 1024 * 1024
            return 1

    kernel = FakeKernel()
    psapi = FakePsapi()

    def load_library(name, **_kwargs):
        assert name in {"kernel32", "psapi"}
        return kernel if name == "kernel32" else psapi

    with patch.object(resources.platform, "system", return_value="Windows"), \
         patch.object(resources.ctypes, "WinDLL", side_effect=load_library, create=True):
        result = resources._windows_processes(1)
    assert result == [resources.ProcessInfo(42, "good.exe", 2 * 1024 * 1024)]


def test_windows_memory_uses_ctypes_uint64_when_wintypes_lacks_ulonglong():
    class FakeFunction:
        argtypes = None
        restype = None

        def __call__(self, status_pointer):
            status = status_pointer._obj
            status.ullTotalPhys = 8 * 1024 * 1024 * 1024
            status.ullAvailPhys = 3 * 1024 * 1024 * 1024
            return 1

    global_memory_status = FakeFunction()
    kernel32 = SimpleNamespace(GlobalMemoryStatusEx=global_memory_status)
    had_ulonglong = hasattr(wintypes, "ULONGLONG")
    original_ulonglong = getattr(wintypes, "ULONGLONG", None)
    try:
        if had_ulonglong:
            del wintypes.ULONGLONG
        with patch.object(resources.ctypes, "windll", SimpleNamespace(kernel32=kernel32), create=True):
            result = resources._windows_memory()
    finally:
        if had_ulonglong:
            wintypes.ULONGLONG = original_ulonglong

    assert result == resources.MemoryStats(
        total_bytes=8 * 1024 * 1024 * 1024,
        available_bytes=3 * 1024 * 1024 * 1024,
        used_bytes=5 * 1024 * 1024 * 1024,
    )


def test_windows_process_collection_binds_memory_api_and_skips_failed_query():
    class FakeFunction:
        def __init__(self, callback):
            self.callback = callback
            self.argtypes = None
            self.restype = None

        def __call__(self, *args):
            return self.callback(*args)

    class FakeKernel:
        def __init__(self):
            self.OpenProcess = FakeFunction(lambda access, inherit, pid: 123)
            self.CloseHandle = FakeFunction(lambda handle: 1)
            self.QueryFullProcessImageNameW = FakeFunction(lambda *args: 0)

    class FakePsapi:
        def __init__(self):
            self.EnumProcesses = FakeFunction(self.enum_processes)
            self.GetProcessMemoryInfo = FakeFunction(lambda *args: 0)

        @staticmethod
        def enum_processes(buffer, size, returned):
            buffer[0] = 42
            returned._obj.value = resources.ctypes.sizeof(resources.ctypes.c_ulong)
            return 1

    kernel = FakeKernel()
    psapi = FakePsapi()

    def load_library(name, **_kwargs):
        return kernel if name == "kernel32" else psapi

    with patch.object(resources.platform, "system", return_value="Windows"), \
         patch.object(resources.ctypes, "WinDLL", side_effect=load_library, create=True):
        result = resources._windows_processes(1)

    assert result == []
    assert psapi.GetProcessMemoryInfo.restype is wintypes.BOOL
    assert psapi.GetProcessMemoryInfo.argtypes[0] is wintypes.HANDLE
    assert psapi.GetProcessMemoryInfo.argtypes[2] is wintypes.DWORD


def test_collect_unsupported_platform_returns_safe_partial_snapshot():
    with patch.object(resources.platform, "system", return_value="Darwin"):
        snapshot = resources.collect_snapshot(limit=1)
    assert snapshot.memory is None
    assert snapshot.processes == ()
    assert snapshot.warning
    assert snapshot.backend == "unsupported-darwin"


def test_linux_process_collection_does_not_stop_before_late_large_process(monkeypatch):
    entries = [str(pid) for pid in range(1, 8)]
    monkeypatch.setattr(resources.os, "listdir", lambda path: entries)

    def fake_read_text(self, **_kwargs):
        pid = int(self.parent.name)
        rss = 1 if pid != 7 else 10_000
        return f"Name:\tprocess-{pid}\nVmRSS:\t{rss} kB\n"

    monkeypatch.setattr(resources.Path, "read_text", fake_read_text)

    result = resources._linux_processes(2)

    assert result == [
        resources.ProcessInfo(7, "process-7", 10_000 * 1024),
        resources.ProcessInfo(1, "process-1", 1024),
    ]


def test_linux_process_collection_keeps_limit_and_handles_proc_races(monkeypatch):
    entries = ["1", "2", "3", "not-a-pid"]
    monkeypatch.setattr(resources.os, "listdir", lambda path: entries)

    def fake_read_text(self, **_kwargs):
        if self.parent.name == "2":
            raise FileNotFoundError(self)
        if self.parent.name == "3":
            return "Name:\tbroken\nVmRSS:\tbad kB\n"
        return "Name:\tvalid\nVmRSS:\t4 kB\n"

    monkeypatch.setattr(resources.Path, "read_text", fake_read_text)

    assert resources._linux_processes(1) == [resources.ProcessInfo(1, "valid", 4096)]


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows APIs")
def test_native_windows_resource_apis_return_real_metrics():
    snapshot = resources.collect_snapshot()
    assert snapshot.backend == "windows-local"
    assert snapshot.memory is not None and snapshot.memory.total_bytes > 0
    assert snapshot.processes
    assert any(process.rss_bytes > 0 for process in snapshot.processes)


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_dashboard_displays_bounded_resource_snapshot():
    app = QApplication.instance() or QApplication([])
    with TemporaryDirectory() as tmp:
        window = MainWindow(Path(tmp))
        try:
            assert window.resource_process_table.rowCount() <= resources.MAX_PROCESSES
            assert window.resource_memory_label.text().startswith("RAM:")
        finally:
            window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_apply_resource_snapshot_displays_memory_backend_and_process_details():
    app = QApplication.instance() or QApplication([])
    snapshot = resources.ResourceSnapshot(
        memory=resources.MemoryStats(
            total_bytes=6 * 1024**3,
            available_bytes=2 * 1024**3,
            used_bytes=4 * 1024**3,
        ),
        processes=(resources.ProcessInfo(321, "worker.exe", 3 * 1024**2),),
        backend="synthetic-backend",
    )
    with TemporaryDirectory() as tmp:
        window = MainWindow(Path(tmp))
        try:
            window._resource_timer.stop()
            window._apply_resource_snapshot(snapshot)

            assert window.resource_memory_label.text() == (
                "RAM: 66.7% مستخدمة — 4.00 من 6.00 GiB "
                "(المتاح 2.00 GiB) — synthetic-backend"
            )
            assert window.resource_warning_label.text() == ""
            assert window.resource_process_table.rowCount() == 1
            assert [
                window.resource_process_table.item(0, column).text()
                for column in range(3)
            ] == ["321", "worker.exe", "3.0 MiB"]
        finally:
            window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
@pytest.mark.parametrize(
    "snapshot",
    [
        resources.ResourceSnapshot(
            memory=None,
            processes=(resources.ProcessInfo(321, "worker.exe", 3 * 1024**2),),
            backend="partial-backend",
            warning="memory unavailable",
        ),
        resources.ResourceSnapshot(
            memory=resources.MemoryStats(6 * 1024**3, 2 * 1024**3, 4 * 1024**3),
            processes=(resources.ProcessInfo(321, "worker.exe", 3 * 1024**2),),
            backend="warning-backend",
            warning="partial measurement",
        ),
    ],
)
def test_apply_resource_snapshot_warning_or_unavailable_measurement_displays_new_rows(snapshot):
    app = QApplication.instance() or QApplication([])
    old_snapshot = resources.ResourceSnapshot(
        memory=resources.MemoryStats(6 * 1024**3, 2 * 1024**3, 4 * 1024**3),
        processes=(resources.ProcessInfo(111, "old-worker.exe", 1 * 1024**2),),
        backend="healthy-backend",
    )
    new_process = resources.ProcessInfo(321, "new-worker.exe", 3 * 1024**2)
    snapshot = resources.ResourceSnapshot(
        memory=snapshot.memory,
        processes=(new_process,),
        backend=snapshot.backend,
        warning=snapshot.warning,
    )
    with TemporaryDirectory() as tmp:
        window = MainWindow(Path(tmp))
        try:
            window._resource_timer.stop()
            window._apply_resource_snapshot(old_snapshot)
            assert window.resource_process_table.rowCount() == 1

            window._apply_resource_snapshot(snapshot)

            assert window.resource_process_table.rowCount() == 1
            assert [
                window.resource_process_table.item(0, column).text()
                for column in range(3)
            ] == ["321", "new-worker.exe", "3.0 MiB"]
            assert "old-worker.exe" not in window.resource_process_table.item(0, 1).text()
            assert window.resource_warning_label.text() == snapshot.warning
            assert "0.0%" not in window.resource_memory_label.text()
            assert "0.00" not in window.resource_memory_label.text()
        finally:
            window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_apply_empty_resource_snapshot_clears_old_rows():
    app = QApplication.instance() or QApplication([])
    old_snapshot = resources.ResourceSnapshot(
        memory=resources.MemoryStats(6 * 1024**3, 2 * 1024**3, 4 * 1024**3),
        processes=(resources.ProcessInfo(111, "old-worker.exe", 1 * 1024**2),),
        backend="healthy-backend",
    )
    empty_snapshot = resources.ResourceSnapshot(
        memory=None,
        processes=(),
        backend="empty-backend",
        warning="process measurement unavailable",
    )
    with TemporaryDirectory() as tmp:
        window = MainWindow(Path(tmp))
        try:
            window._resource_timer.stop()
            window._apply_resource_snapshot(old_snapshot)
            assert window.resource_process_table.rowCount() == 1

            window._apply_resource_snapshot(empty_snapshot)

            assert window.resource_process_table.rowCount() == 0
            assert window.resource_warning_label.text() == empty_snapshot.warning
        finally:
            window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_apply_resource_snapshot_exception_clears_old_rows_without_successful_zero():
    app = QApplication.instance() or QApplication([])
    healthy = resources.ResourceSnapshot(
        memory=resources.MemoryStats(6 * 1024**3, 2 * 1024**3, 4 * 1024**3),
        processes=(resources.ProcessInfo(321, "worker.exe", 3 * 1024**2),),
        backend="healthy-backend",
    )
    with TemporaryDirectory() as tmp:
        window = MainWindow(Path(tmp))
        try:
            window._resource_timer.stop()
            window._apply_resource_snapshot(healthy)
            assert window.resource_process_table.rowCount() == 1

            window._apply_resource_snapshot(RuntimeError("synthetic failure"))

            assert window.resource_process_table.rowCount() == 0
            assert window.resource_memory_label.text() == "RAM: تعذر القياس"
            assert "RuntimeError" in window.resource_warning_label.text()
            assert "0" not in window.resource_memory_label.text()
        finally:
            window.close()
