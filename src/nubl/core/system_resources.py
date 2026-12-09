"""Best-effort, read-only local memory and process metrics.

This module deliberately avoids network access, package-level monitoring dependencies,
and process control. Every process listing is capped and failures are returned as an
empty/partial snapshot rather than escaping into the UI.
"""
from __future__ import annotations

import ctypes
import heapq
import ntpath
import os
import platform
from dataclasses import dataclass
from pathlib import Path


MAX_PROCESSES = 50


@dataclass(frozen=True)
class MemoryStats:
    total_bytes: int
    available_bytes: int
    used_bytes: int

    @property
    def used_percent(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return max(0.0, min(100.0, self.used_bytes * 100.0 / self.total_bytes))


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    rss_bytes: int


@dataclass(frozen=True)
class ResourceSnapshot:
    memory: MemoryStats | None
    processes: tuple[ProcessInfo, ...]
    backend: str
    warning: str | None = None


def _linux_memory() -> MemoryStats | None:
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            key, _, rest = line.partition(":")
            number = rest.strip().split(maxsplit=1)[0]
            values[key] = int(number) * 1024  # meminfo reports kB.
    except (OSError, ValueError, IndexError):
        return None
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    if not total:
        return None
    available = max(0, min(total, available))
    return MemoryStats(total, available, total - available)


def _linux_processes(limit: int) -> list[ProcessInfo]:
    # Keep only the best ``limit`` entries while scanning all PIDs.  The old
    # limit*2 early-stop was not a safe approximation: /proc enumeration order
    # is not a ranking, so a large process appearing later could be omitted.
    best: list[tuple[int, int, int, str]] = []
    try:
        pids = (entry for entry in os.listdir("/proc") if entry.isdigit())
        for pid_text in pids:
            pid = int(pid_text)
            try:
                status = Path("/proc", pid_text, "status").read_text(encoding="utf-8", errors="replace")
                name = next((line.split(":", 1)[1].strip() for line in status.splitlines() if line.startswith("Name:")), "unknown")
                rss_line = next((line for line in status.splitlines() if line.startswith("VmRSS:")), "")
                rss = int(rss_line.split()[1]) * 1024 if rss_line else 0
            except (OSError, ValueError, IndexError):
                continue
            rss = max(0, rss)
            process_name = name[:120] or "unknown"
            # Lower RSS is evicted first; for equal RSS, lower PIDs win.
            candidate = (rss, -pid, pid, process_name)
            if len(best) < limit:
                heapq.heappush(best, candidate)
            elif candidate > best[0]:
                heapq.heapreplace(best, candidate)
    except OSError:
        return []
    return [
        ProcessInfo(pid, name, rss)
        for rss, _negative_pid, pid, name in sorted(best, key=lambda item: (-item[0], item[2]))
    ]


def _windows_memory() -> MemoryStats | None:
    from ctypes import wintypes

    class _MemoryStatus(ctypes.Structure):
        _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

    status = _MemoryStatus()
    status.dwLength = ctypes.sizeof(status)
    try:
        global_memory_status = ctypes.windll.kernel32.GlobalMemoryStatusEx
        global_memory_status.argtypes = [ctypes.POINTER(_MemoryStatus)]
        global_memory_status.restype = wintypes.BOOL
        if not global_memory_status(ctypes.byref(status)):
            return None
    except (AttributeError, OSError):
        return None
    total = int(status.ullTotalPhys)
    available = min(total, int(status.ullAvailPhys))
    return MemoryStats(total, available, max(0, total - available)) if total else None


def _windows_processes(limit: int) -> list[ProcessInfo]:
    """Read process metrics through Windows APIs, never through a localized CLI.

    DLL handles are selected explicitly rather than resolving an executable through
    PATH. Access-denied processes are normal on Windows and are skipped safely.
    """
    if platform.system() != "Windows":
        return []
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        from ctypes import wintypes

        enum_processes = psapi.EnumProcesses
        enum_processes.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
                                   ctypes.POINTER(wintypes.DWORD)]
        enum_processes.restype = wintypes.BOOL

        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        query_name = getattr(kernel32, "QueryFullProcessImageNameW", None)
        if query_name is not None:
            query_name.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                   ctypes.POINTER(wintypes.DWORD)]
            query_name.restype = wintypes.BOOL

        get_memory = psapi.GetProcessMemoryInfo
    except (AttributeError, OSError, TypeError):
        return []

    class _Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
    get_memory.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Counters), wintypes.DWORD]
    get_memory.restype = wintypes.BOOL

    pids = (wintypes.DWORD * 4096)()
    returned = wintypes.DWORD()
    try:
        if not enum_processes(pids, ctypes.sizeof(pids), ctypes.byref(returned)):
            return []
    except (OSError, TypeError):
        return []

    result: list[ProcessInfo] = []
    count = min(int(returned.value) // ctypes.sizeof(wintypes.DWORD), len(pids))
    for index in range(count):
        pid = int(pids[index])
        if not pid:
            continue
        handle = open_process(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION (Windows 7+)
        if not handle:
            continue
        try:
            counters = _Counters()
            counters.cb = ctypes.sizeof(counters)
            if not get_memory(handle, ctypes.byref(counters), ctypes.sizeof(counters)):
                continue
            name = "unknown"
            if query_name is not None:
                buffer = ctypes.create_unicode_buffer(512)
                length = wintypes.DWORD(len(buffer))
                if query_name(handle, 0, buffer, ctypes.byref(length)):
                    name = ntpath.basename(buffer.value) or "unknown"
            result.append(ProcessInfo(pid, name[:120], max(0, int(counters.WorkingSetSize))))
        except (OSError, TypeError, ValueError):
            continue
        finally:
            close_handle(handle)
        if len(result) >= limit * 2:
            break
    return sorted(result, key=lambda item: (-item.rss_bytes, item.pid))[:limit]


def collect_snapshot(*, limit: int = MAX_PROCESSES) -> ResourceSnapshot:
    """Collect a bounded, read-only snapshot; never raises for platform gaps."""
    if not isinstance(limit, int) or not 1 <= limit <= MAX_PROCESSES:
        raise ValueError(f"limit must be between 1 and {MAX_PROCESSES}")
    system = platform.system()
    if system == "Linux":
        memory, processes, backend = _linux_memory(), _linux_processes(limit), "linux-procfs"
    elif system == "Windows":
        memory, processes, backend = _windows_memory(), _windows_processes(limit), "windows-local"
    else:
        memory, processes, backend = None, [], f"unsupported-{system.lower() or 'unknown'}"
    warning = None
    if memory is None or not processes:
        warning = "تعذر الحصول على بعض قياسات النظام؛ المعروض أفضل جهد فقط."
    return ResourceSnapshot(memory, tuple(processes), backend, warning)
