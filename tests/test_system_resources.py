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
