"""Experimental Windows Job Object ownership for one locally-created process tree."""
from __future__ import annotations

import ctypes
import itertools
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Protocol, Sequence


class WindowsJobProcessError(RuntimeError):
    """Base error for this experimental Windows-only lifecycle."""


class WindowsJobProcessUnavailable(WindowsJobProcessError):
    """Raised when the native Windows implementation is requested elsewhere."""


class WindowsJobProcessStartError(WindowsJobProcessError):
    """Raised when startup fails, including any handles left after cleanup.

    ``cleanup_owner`` is retained by the exception when startup cleanup could
    not prove that the process handle was signalled.  Call
    ``cleanup_owner.retry_cleanup()`` (or ``retry_cleanup()`` on this error)
    with the same owner/API to retry; callers must not close the raw process
    handle themselves before a wait on that exact handle succeeds.
    """

    def __init__(self, message: str, *, original_error: BaseException | None = None,
                 unclosed_handles: tuple[tuple[str, Any], ...] = (),
                 cleanup_errors: tuple[tuple[str, BaseException], ...] = (),
                 cleanup_owner: "_StartupCleanupOwner | None" = None):
        super().__init__(message)
        self.original_error = original_error
        self.unclosed_handles = unclosed_handles
        self.cleanup_errors = cleanup_errors
        self.cleanup_owner = cleanup_owner
        self.cleanup_id = cleanup_owner.cleanup_id if cleanup_owner is not None else None

    def retry_cleanup(self, timeout: float | None = None) -> tuple[tuple[str, Any], ...]:
        """Retry cleanup owned by this exception and return still-open handles."""
        if self.cleanup_owner is None:
            return self.unclosed_handles
        remaining, errors = self.cleanup_owner.retry_cleanup(timeout)
        if not remaining and self.cleanup_id is not None:
            startup_cleanup_registry.discard(self.cleanup_id)
        self.unclosed_handles = remaining
        self.cleanup_errors = errors
        return remaining


class WindowsJobProcessWaitError(WindowsJobProcessError):
    """Raised when WaitForSingleObject returns WAIT_FAILED."""


class WindowsJobProcessCloseError(WindowsJobProcessError):
    """Raised when one or more owned handles could not be closed."""


class _StartupCleanupOwner:
    """Exception-owned, retryable startup cleanup state.

    This owner deliberately retains the native API and every still-owned
    handle.  It never closes a process handle until a wait on that same handle
    is signalled; a timeout therefore remains retryable rather than becoming
    an untracked native-handle leak.
    """

    def __init__(self, api: _Api, job: Any, process: Any, thread: Any):
        self.api = api
        self.handles = {name: handle for name, handle in (
            ("thread", thread), ("process", process), ("job", job)
        ) if handle is not None}
        self.errors: list[tuple[str, BaseException]] = []
        self._lock = threading.RLock()
        self.cleanup_id: int | None = None

    @property
    def unclosed_handles(self) -> tuple[tuple[str, Any], ...]:
        with self._lock:
            return tuple((name, handle) for name, handle in self.handles.items())

    def has_open_handles(self) -> bool:
        with self._lock:
            return bool(self.handles)

    def retry_cleanup(self, timeout: float | None = None) -> tuple[tuple[tuple[str, Any], ...], tuple[tuple[str, BaseException], ...]]:
        """Retry termination/wait and close only handles proven safe to close."""
        with self._lock:
            return self._retry_cleanup_locked(timeout)

    def _retry_cleanup_locked(self, timeout: float | None = None) -> tuple[tuple[tuple[str, Any], ...], tuple[tuple[str, BaseException], ...]]:
        """Perform cleanup while the owner lock is held."""
        timeout_ms = _timeout_ms(timeout)
        process = self.handles.get("process")
        job = self.handles.get("job")
        errors: list[tuple[str, BaseException]] = []
        waited = False
        if process is not None:
            _, errors, waited = _terminate_process_best_effort(self.api, process, job, timeout_ms=timeout_ms)
        # Thread may be released after the process attempt; the root process
        # handle is retained until this exact handle is signalled.
        for name in ("thread",):
            handle = self.handles.get(name)
            if handle is None:
                continue
            try:
                self.api.close_handle(handle)
            except BaseException as exc:
                errors.append((name, exc))
            else:
                del self.handles[name]
        if process is not None and waited:
            try:
                self.api.close_handle(process)
            except BaseException as exc:
                errors.append(("process", exc))
            else:
                del self.handles["process"]
        # Closing the Job after the process handle follows the historical
        # ownership order; this is not evidence that the Job became empty.
        handle = self.handles.get("job")
        if handle is not None:
            try:
                self.api.close_handle(handle)
            except BaseException as exc:
                errors.append(("job", exc))
            else:
                del self.handles["job"]
        self.errors = errors
        return self.unclosed_handles, tuple(errors)


class WindowsJobProcessCapacityError(WindowsJobProcessStartError):
    """Raised before any native resource is allocated when capacity is full."""


class StartupCleanupRegistry:
    """Bounded registry and reservation pool for startup cleanup owners.

    A reservation is acquired before native creation.  It remains occupied by
    either a successful startup (until ownership is transferred) or a failed
    startup owner (until all handles are closed).  There is deliberately no
    overflow container: capacity is a hard resource bound.
    """

    def __init__(self, capacity: int = 64):
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise ValueError("capacity must be a positive integer")
        self.capacity = capacity
        self._owners: dict[int, _StartupCleanupOwner] = {}
        self._reserved: set[int] = set()
        self._ids = itertools.count(1)
        self._lock = threading.RLock()

    def reserve(self) -> int:
        with self._lock:
            if len(self._reserved) >= self.capacity:
                raise WindowsJobProcessCapacityError(
                    f"Windows Job Object startup capacity exhausted ({self.capacity} active reservation(s))"
                )
            token = next(self._ids)
            self._reserved.add(token)
            return token

    def release(self, token: int) -> bool:
        with self._lock:
            if token in self._owners:
                return False
            if token not in self._reserved:
                return False
            self._reserved.remove(token)
            return True

    def register(self, owner: _StartupCleanupOwner, token: int | None = None) -> int:
        """Attach an owner to a reserved slot, retaining it strongly for GC safety."""
        with self._lock:
            if token is None:
                token = self.reserve()
            if token not in self._reserved or token in self._owners:
                raise RuntimeError("invalid or already-consumed startup reservation")
            self._owners[token] = owner
            owner.cleanup_id = token
            return token

    def discard(self, token: int) -> bool:
        """Release only after the owner has atomically reached zero handles."""
        with self._lock:
            owner = self._owners.get(token)
        if owner is None:
            return self.release(token)
        if owner.has_open_handles():
            return False
        with self._lock:
            current = self._owners.get(token)
            if current is not owner or owner.has_open_handles():
                return False
            del self._owners[token]
            self._reserved.discard(token)
            if owner.cleanup_id == token:
                owner.cleanup_id = None
            return True

    def retry(self, token: int, timeout: float | None = None):
        with self._lock:
            owner = self._owners.get(token)
        if owner is None:
            return (), ()
        remaining, errors = owner.retry_cleanup(timeout)
        if not remaining:
            self.discard(token)
        return remaining, errors

    def snapshot(self):
        with self._lock:
            owners = tuple(self._owners.items())
        return tuple((token, owner.unclosed_handles) for token, owner in owners)

    def retry_all(self, timeout: float | None = None):
        with self._lock:
            tokens = tuple(self._owners)
        return {token: self.retry(token, timeout) for token in tokens}

    @property
    def reserved_count(self) -> int:
        with self._lock:
            return len(self._reserved)


startup_cleanup_registry = StartupCleanupRegistry()


@dataclass(frozen=True)
class JobStopReport:
    terminate_requested: bool
    terminate_delivered: bool
    root_exited: bool | None
    active_count: int | None
    all_processes_observed_stopped: bool
    uncertain: bool
    elapsed_seconds: float
    limitation: str


class _Api(Protocol):
    def create_job(self) -> Any: ...
    def configure_job_kill_on_close(self, job: Any) -> None: ...
    def create_process_suspended(self, command_line: str, cwd: str | None, env: Mapping[str, str] | None) -> tuple[Any, Any]: ...
    def assign_process(self, job: Any, process: Any) -> None: ...
    def resume_thread(self, thread: Any) -> None: ...
    def wait_handle(self, handle: Any, timeout_ms: int) -> bool: ...
    def active_count(self, job: Any) -> int: ...
    def terminate_job(self, job: Any, exit_code: int) -> None: ...
    def terminate_process(self, process: Any, exit_code: int) -> None: ...
    def close_handle(self, handle: Any) -> None: ...


class WindowsJobProcess:
    """Own a suspended root and its assigned Windows Job Object.

    All lifecycle operations are serialized.  A successful stop requires both an
    observed ``ActiveProcesses == 0`` and successful closure of every owned
    handle; otherwise the report remains explicitly uncertain.
    """

    def __init__(self, api: _Api, job: Any, process: Any, thread: Any):
        self._api = api
        self._job = job
        self._process = process
        self._thread = thread
        self._closed = False
        self._root_exited: bool | None = None
        self._last_active_count: int | None = None
        self._all_processes_observed_stopped = False
        self._lock = threading.RLock()

    @classmethod
    def start(cls, command: Sequence[str | os.PathLike[str]], *, cwd: str | os.PathLike[str] | None = None,
              env: Mapping[str, str] | None = None, _api: _Api | None = None) -> "WindowsJobProcess":
        _validate_command(command)
        _validate_environment(env)
        cwd_text = _validate_cwd(cwd)
        api = _api or _native_api()
        if _api is None and os.name != "nt":
            raise WindowsJobProcessUnavailable("Windows Job Objects are unavailable on this host")
        command_line = subprocess.list2cmdline([os.fspath(item) for item in command])
        # Reserve before selecting/creating any native resource.  A full pool
        # therefore fails deterministically without calling the native API.
        reservation = startup_cleanup_registry.reserve()
        job = process = thread = None
        try:
            job = api.create_job()
            api.configure_job_kill_on_close(job)
            process, thread = api.create_process_suspended(command_line, cwd_text, env)
            api.assign_process(job, process)
            api.resume_thread(thread)
            # Ownership has moved to the returned object; the startup slot is
            # no longer needed and must not retain the live process.
            startup_cleanup_registry.release(reservation)
            return cls(api, job, process, thread)
        except BaseException as exc:
            cleanup_owner = _StartupCleanupOwner(api, job, process, thread)
            unclosed, cleanup_errors = cleanup_owner.retry_cleanup(0)
            if unclosed:
                startup_cleanup_registry.register(cleanup_owner, reservation)
            else:
                # Failed startup reached a terminal cleanup state; release the
                # reservation only after every owned handle was closed.
                startup_cleanup_registry.release(reservation)
            detail = f"Windows Job Object startup failed: {exc}"
            if cleanup_errors:
                detail += "; cleanup also failed for: " + ", ".join(name for name, _ in cleanup_errors)
            raise WindowsJobProcessStartError(
                detail,
                original_error=exc,
                unclosed_handles=unclosed,
                cleanup_errors=cleanup_errors,
                cleanup_owner=cleanup_owner,
            ) from exc

    @property
    def root_exited(self) -> bool | None:
        with self._lock:
            return self._root_exited

    def wait(self, timeout: float | None = None) -> bool:
        _validate_timeout(timeout)
        with self._lock:
            if self._closed:
                return bool(self._root_exited)
            if self._process is None:
                return bool(self._root_exited)
            signaled = self._api.wait_handle(self._process, _timeout_ms(timeout))
            if signaled:
                self._root_exited = True
                self._close_process_handles_locked()
            return signaled

    def stop(self, timeout: float = 2.0) -> JobStopReport:
        _validate_timeout(timeout)
        started = time.monotonic()
        with self._lock:
            if self._closed:
                observed = self._all_processes_observed_stopped
                return JobStopReport(
                    False, False, self._root_exited, self._last_active_count,
                    observed, not observed, 0.0,
                    _LIMITATION if observed else f"No post-close observation of an empty Job Object. {_LIMITATION}",
                )
            delivered = False
            active: int | None = None
            root_exited = self._root_exited
            process_waited = root_exited is True
            close_error: BaseException | None = None
            deadline = started + timeout
            job_termination_error: BaseException | None = None
            try:
                try:
                    self._api.terminate_job(self._job, 1)
                    delivered = True
                except BaseException as exc:
                    job_termination_error = exc
                process_terminated, process_errors, process_waited = _terminate_process_best_effort(
                    self._api, self._process, self._job, timeout_ms=_remaining_ms(deadline)
                )
                if job_termination_error is not None:
                    process_errors.insert(0, ("terminate_job", job_termination_error))
                if process_errors:
                    return self._uncertain_report(
                        started, delivered, root_exited, active,
                        "Independent process termination was not fully confirmed: "
                        + "; ".join(str(error) for _, error in process_errors),
                        preserve_process=not process_waited,
                    )
                if root_exited is None and self._process is not None:
                    root_exited = self._api.wait_handle(self._process, _remaining_ms(deadline))
                    if root_exited:
                        process_waited = True
                        self._root_exited = True
                        self._close_process_handles_locked()
                while True:
                    active = self._api.active_count(self._job)
                    self._last_active_count = active
                    if active == 0 or time.monotonic() >= deadline:
                        break
                    time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
            except BaseException as exc:
                report = self._uncertain_report(
                    started, delivered, root_exited, active,
                    f"Stop operation failed ({type(exc).__name__}): {exc}",
                    preserve_process=not process_waited and root_exited is not True,
                )
                if not isinstance(exc, Exception):
                    raise
                return report
            try:
                self._close_locked()
            except WindowsJobProcessCloseError as exc:
                close_error = exc
            observed = active == 0 and close_error is None
            if active == 0:
                self._all_processes_observed_stopped = True
            limitation = _LIMITATION if close_error is None else f"Handle cleanup failed: {close_error}. {_LIMITATION}"
            return JobStopReport(True, delivered, root_exited, active, observed, not observed,
                                 max(0.0, time.monotonic() - started), limitation)

    def close(self) -> None:
        with self._lock:
            # Retain the process handle only while it is still running or its
            # state cannot be observed.  Once this exact handle is signalled,
            # it is safe to release even if TerminateProcess raced with exit;
            # that observation does not make the Job Object empty.
            if self._process is not None:
                terminated, errors, process_waited = _terminate_process_best_effort(
                    self._api, self._process, self._job, timeout_ms=0
                )
                if not terminated and not process_waited:
                    try:
                        self._close_thread_and_job_locked()
                    except WindowsJobProcessCloseError as close_error:
                        errors.append(("close", close_error))
                    raise WindowsJobProcessCloseError(
                        "independent process termination was not confirmed before closing Job Object"
                    ) from errors[0][1]
            self._close_locked()

    def _close_locked(self) -> None:
        errors: list[BaseException] = []
        for attr in ("_thread", "_process", "_job"):
            handle = getattr(self, attr)
            if handle is None:
                continue
            try:
                self._api.close_handle(handle)
            except BaseException as exc:
                errors.append(exc)
            else:
                setattr(self, attr, None)
        self._closed = self._thread is None and self._process is None and self._job is None
        if errors:
            raise WindowsJobProcessCloseError("one or more owned handles could not be closed") from errors[0]

    def _close_process_handles_locked(self) -> None:
        errors: list[BaseException] = []
        for attr in ("_thread", "_process"):
            handle = getattr(self, attr)
            if handle is None:
                continue
            try:
                self._api.close_handle(handle)
            except BaseException as exc:
                errors.append(exc)
            else:
                setattr(self, attr, None)
        if errors:
            raise WindowsJobProcessCloseError("process handle cleanup failed") from errors[0]

    def _uncertain_report(self, started: float, delivered: bool, root_exited: bool | None,
                         active: int | None, detail: str, *, preserve_process: bool = False) -> JobStopReport:
        try:
            if preserve_process:
                self._close_thread_and_job_locked()
            else:
                self._close_locked()
        except WindowsJobProcessCloseError as exc:
            detail = f"{detail}; cleanup also failed: {exc}"
        return JobStopReport(True, delivered, root_exited, active, False, True,
                             max(0.0, time.monotonic() - started), f"{detail}. {_LIMITATION}")

    def _close_thread_and_job_locked(self) -> None:
        errors: list[BaseException] = []
        for attr in ("_thread", "_job"):
            handle = getattr(self, attr)
            if handle is None:
                continue
            try:
                self._api.close_handle(handle)
            except BaseException as exc:
                errors.append(exc)
            else:
                setattr(self, attr, None)
        self._closed = self._thread is None and self._process is None and self._job is None
        if errors:
            raise WindowsJobProcessCloseError("one or more owned handles could not be closed") from errors[0]


def _terminate_process_best_effort(api: _Api, process: Any, job: Any,
                                   *, timeout_ms: int) -> tuple[bool, list[tuple[str, BaseException]], bool]:
    """Terminate the root independently, then wait and query where possible.

    A successful TerminateProcess plus a signalled wait is positive evidence.
    The returned ``wait_observed`` is separate from termination confirmation:
    a signalled handle permits safe handle cleanup, but does not prove that the
    Job Object is empty. If TerminateProcess races with natural/job
    termination, its failure may be ignored only when this same process handle
    is signalled and ActiveProcesses was observed as zero. A timeout or
    missing job observation is never enough to turn that failure into success.
    """
    if process is None:
        return True, [], False
    errors: list[tuple[str, BaseException]] = []
    terminate_error: BaseException | None = None
    try:
        api.terminate_process(process, 1)
    except BaseException as exc:
        terminate_error = exc
    try:
        wait_observed = api.wait_handle(process, timeout_ms)
        if not wait_observed:
            errors.append(("wait_process", TimeoutError("process termination was not observed")))
    except BaseException as exc:
        wait_observed = False
        errors.append(("wait_process", exc))
    active_observed: int | None = None
    if job is not None:
        try:
            active_observed = api.active_count(job)
        except BaseException as exc:
            errors.append(("query_job", exc))
    if terminate_error is None:
        return not errors, errors, wait_observed
    if wait_observed and active_observed == 0 and not any(name != "terminate_process" for name, _ in errors):
        # The call may race with exit (for example ERROR_ACCESS_DENIED). The
        # wait is on this exact handle and the job query independently proves
        # that no job member remains active.
        return True, [], wait_observed
    errors.insert(0, ("terminate_process", terminate_error))
    return False, errors, wait_observed


_LIMITATION = (
    "This experimental scope does not stop network activity or threads outside the Job Object, "
    "is not a sandbox, and cannot guarantee containment against breakaway or external processes."
)


def _validate_command(command: Sequence[str | os.PathLike[str]]) -> None:
    if isinstance(command, (str, bytes)) or not command:
        raise ValueError("command must be a non-empty sequence")
    if any(not isinstance(item, (str, os.PathLike)) or not os.fspath(item) or "\x00" in os.fspath(item) for item in command):
        raise ValueError("command items must be non-empty strings without NUL")


def _validate_environment(env: Mapping[str, str] | None) -> None:
    if env is None:
        return
    if not isinstance(env, Mapping):
        raise ValueError("env must be a string mapping")
    for key, value in env.items():
        if not isinstance(key, str) or not key or "=" in key or "\x00" in key:
            raise ValueError("environment keys must be non-empty strings without '=' or NUL")
        if not isinstance(value, str) or "\x00" in value:
            raise ValueError("environment values must be strings without NUL")


def _validate_cwd(cwd: str | os.PathLike[str] | None) -> str | None:
    if cwd is None:
        return None
    if not isinstance(cwd, (str, os.PathLike)) or not os.fspath(cwd) or "\x00" in os.fspath(cwd):
        raise ValueError("cwd must be a non-empty path without NUL")
    return os.fspath(cwd)


def _validate_timeout(value: float | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0 or value != value or value == float("inf"):
        raise ValueError("timeout must be finite and non-negative")


def _timeout_ms(seconds: float | None) -> int:
    if seconds is None:
        return 0xFFFFFFFF
    return min(0xFFFFFFFE, max(0, int(seconds * 1000)))


def _remaining_ms(deadline: float) -> int:
    return _timeout_ms(max(0.0, deadline - time.monotonic()))


def _native_api() -> _Api:
    if os.name != "nt":
        raise WindowsJobProcessUnavailable("Windows Job Objects are unavailable on this host")
    return _NativeApi()


# Win32 uses six ULONGLONG fields here (Microsoft winnt.h IO_COUNTERS), not eight.
class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", ctypes.c_ulong), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_ulong),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_ulong), ("SchedulingClass", ctypes.c_ulong)]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_longlong), ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong), ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", ctypes.c_ulong), ("TotalProcesses", ctypes.c_ulong),
                ("ActiveProcesses", ctypes.c_ulong), ("TotalTerminatedProcesses", ctypes.c_ulong)]


class _STARTUPINFO(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_ulong), ("lpReserved", ctypes.c_wchar_p), ("lpDesktop", ctypes.c_wchar_p),
                ("lpTitle", ctypes.c_wchar_p), ("dwX", ctypes.c_ulong), ("dwY", ctypes.c_ulong),
                ("dwXSize", ctypes.c_ulong), ("dwYSize", ctypes.c_ulong), ("dwXCountChars", ctypes.c_ulong),
                ("dwYCountChars", ctypes.c_ulong), ("dwFillAttribute", ctypes.c_ulong), ("dwFlags", ctypes.c_ulong),
                ("wShowWindow", ctypes.c_ushort), ("cbReserved2", ctypes.c_ushort), ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", ctypes.c_void_p), ("hStdOutput", ctypes.c_void_p), ("hStdError", ctypes.c_void_p)]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", ctypes.c_void_p), ("hThread", ctypes.c_void_p), ("dwProcessId", ctypes.c_ulong), ("dwThreadId", ctypes.c_ulong)]


if os.name == "nt":
    class _NativeApi:
        def __init__(self):
            self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self._set_prototypes()

        def _set_prototypes(self):
            k = self.k32
            k.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            k.CreateJobObjectW.restype = ctypes.c_void_p
            k.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
            k.SetInformationJobObject.restype = ctypes.c_int
            k.CreateProcessW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(_STARTUPINFO), ctypes.POINTER(_PROCESS_INFORMATION)]
            k.CreateProcessW.restype = ctypes.c_int
            k.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            k.AssignProcessToJobObject.restype = ctypes.c_int
            k.ResumeThread.argtypes = [ctypes.c_void_p]
            k.ResumeThread.restype = ctypes.c_ulong
            k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
            k.WaitForSingleObject.restype = ctypes.c_ulong
            k.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
            k.QueryInformationJobObject.restype = ctypes.c_int
            k.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
            k.TerminateJobObject.restype = ctypes.c_int
            k.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
            k.TerminateProcess.restype = ctypes.c_int
            k.CloseHandle.argtypes = [ctypes.c_void_p]
            k.CloseHandle.restype = ctypes.c_int

        @staticmethod
        def _error(name: str) -> OSError:
            return OSError(ctypes.get_last_error(), name)

        def create_job(self):
            handle = self.k32.CreateJobObjectW(None, None)
            if not handle:
                raise self._error("CreateJobObjectW")
            return handle

        def configure_job_kill_on_close(self, job):
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = 0x00002000
            if not self.k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise self._error("SetInformationJobObject")

        def create_process_suspended(self, command_line, cwd, env):
            si, pi = _STARTUPINFO(), _PROCESS_INFORMATION()
            si.cb = ctypes.sizeof(si)
            block = None
            flags = 0x00000004
            if env is not None:
                block = ctypes.create_unicode_buffer("\0".join(f"{k}={v}" for k, v in sorted(env.items())) + "\0\0")
                flags |= 0x00000400
            command = ctypes.create_unicode_buffer(command_line)
            if not self.k32.CreateProcessW(None, command, None, None, 0, flags, block, cwd, ctypes.byref(si), ctypes.byref(pi)):
                raise self._error("CreateProcessW")
            return pi.hProcess, pi.hThread

        def assign_process(self, job, process):
            if not self.k32.AssignProcessToJobObject(job, process):
                raise self._error("AssignProcessToJobObject")

        def resume_thread(self, thread):
            if self.k32.ResumeThread(thread) == 0xFFFFFFFF:
                raise self._error("ResumeThread")

        def wait_handle(self, handle, timeout_ms):
            result = self.k32.WaitForSingleObject(handle, timeout_ms)
            if result == 0:
                return True
            if result == 0x102:
                return False
            if result == 0xFFFFFFFF:
                raise WindowsJobProcessWaitError(str(self._error("WaitForSingleObject")))
            raise WindowsJobProcessWaitError(f"WaitForSingleObject returned unexpected status 0x{result:08x}")

        def active_count(self, job):
            info = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
            if not self.k32.QueryInformationJobObject(job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
                raise self._error("QueryInformationJobObject")
            return int(info.ActiveProcesses)

        def terminate_job(self, job, exit_code):
            if not self.k32.TerminateJobObject(job, exit_code):
                raise self._error("TerminateJobObject")

        def terminate_process(self, process, exit_code):
            if not self.k32.TerminateProcess(process, exit_code):
                raise self._error("TerminateProcess")

        def close_handle(self, handle):
            if not self.k32.CloseHandle(handle):
                raise self._error("CloseHandle")
else:
    _NativeApi = None  # type: ignore[assignment,misc]
