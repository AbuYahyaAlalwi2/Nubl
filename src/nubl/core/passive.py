"""Explicit, passive Certificate Transparency research via the fixed crt.sh endpoint.

This module never contacts a supplied target.  It only requests the public crt.sh
HTTPS endpoint, and stores a small, redacted summary through EvidenceStore.  It
does not run an active scanner, invoke UI code, or apply a domain guard.
"""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import islice
from typing import Any, Iterable

import requests

from .hosts import normalize_host
from .scope_errors import ScopeDenied

CRT_SH_ENDPOINT = "https://crt.sh/"
DEFAULT_TIMEOUT = (3.05, 8.0)
DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
DEFAULT_MAX_RESULTS = 100
DEFAULT_MAX_CONCURRENCY = 4
TOOL_VERSION = "1"


class PassiveResearchError(RuntimeError):
    """Expected, fail-closed errors from the passive source."""


class PassiveResearcher:
    """Run an explicitly requested, bounded CT lookup.

    ``evidence_store`` is intentionally injected; this class has no import-time
    work and does not write files or make requests until ``search`` is called.
    """

    def __init__(self, evidence_store: Any, *, session: Any = requests,
                 max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
                 max_results: int = DEFAULT_MAX_RESULTS):
        if max_response_bytes < 1 or max_results < 1:
            raise ValueError("حدود الاستجابة والنتائج يجب أن تكون موجبة")
        self.evidence_store = evidence_store
        self.session = session
        self.max_response_bytes = max_response_bytes
        self.max_results = max_results

    @staticmethod
    def _host(value: str) -> str:
        try:
            host = normalize_host(value)
        except (ScopeDenied, TypeError, ValueError) as exc:
            raise PassiveResearchError("اسم DNS غير صالح") from exc
        # A query value is logged by HTTP libraries; only validated DNS reaches it.
        return host

    def _read_bounded(self, response: Any, cancel: threading.Event | None = None) -> bytes:
        data = bytearray()
        iterator = response.iter_content(chunk_size=8192) if hasattr(response, "iter_content") else (response.content,)
        for chunk in iterator:
            if cancel and cancel.is_set():
                raise PassiveResearchError("أُلغيت المهمة")
            if not chunk:
                continue
            data.extend(chunk)
            if len(data) > self.max_response_bytes:
                raise PassiveResearchError("استجابة المصدر تجاوزت الحد")
        return bytes(data)

    def _request(self, host: str, cancel: threading.Event | None) -> bytes:
        if cancel and cancel.is_set():
            raise PassiveResearchError("أُلغيت المهمة")
        try:
            response = self.session.get(
                CRT_SH_ENDPOINT,
                params={"q": f"%.{host}", "output": "json"},
                timeout=DEFAULT_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )
        except (requests.RequestException, OSError) as exc:
            raise PassiveResearchError("تعذر الوصول إلى مصدر البحث العام") from exc
        try:
            if cancel and cancel.is_set():
                raise PassiveResearchError("أُلغيت المهمة")
            if getattr(response, "is_redirect", False) or getattr(response, "is_permanent_redirect", False):
                raise PassiveResearchError("تم رفض إعادة التوجيه")
            if getattr(response, "status_code", 0) != 200:
                raise PassiveResearchError("أعاد المصدر حالة HTTP غير ناجحة")
            return self._read_bounded(response, cancel)
        except (requests.RequestException, OSError) as exc:
            raise PassiveResearchError("تعذرت قراءة استجابة المصدر العام") from exc
        finally:
            if hasattr(response, "close"):
                response.close()

    def _redact(self, payload: bytes, host: str, cancel: threading.Event | None) -> bytes:
        try:
            records = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PassiveResearchError("استجابة JSON غير صالحة") from exc
        if not isinstance(records, list):
            raise PassiveResearchError("صيغة نتائج المصدر غير صالحة")
        names: set[str] = set()
        for record in records:
            if cancel and cancel.is_set():
                raise PassiveResearchError("أُلغيت المهمة")
            if not isinstance(record, dict):
                continue
            raw = record.get("name_value")
            if not isinstance(raw, str):
                continue
            for candidate in raw.splitlines():
                candidate = candidate.strip().lower().lstrip("*.").rstrip(".")
                if not candidate or len(candidate) > 253:
                    continue
                try:
                    normalized = normalize_host(candidate)
                except (ScopeDenied, TypeError, ValueError):
                    continue
                if normalized == host or normalized.endswith("." + host):
                    names.add(normalized)
                if len(names) >= self.max_results:
                    break
            if len(names) >= self.max_results:
                break
        # Deliberately no raw response, certificate fields, email, or source query.
        return json.dumps({"source": "crt.sh", "asset": host,
                           "candidate_names": sorted(names),
                           "review_required": True}, ensure_ascii=False,
                          sort_keys=True, separators=(",", ":")).encode("utf-8")

    def search(self, target: str, *, cancel: threading.Event | None = None,
               program_id: int | None = None, capability_id: str | None = None) -> dict[str, Any]:
        """Perform one explicitly requested crt.sh lookup and save redacted evidence.

        Cancellation is cooperative: a blocked HTTP read cannot be interrupted
        synchronously, and a result may still be saved if cancellation races
        with the final check before ``EvidenceStore.save``.
        """
        host = self._host(target)
        payload = self._request(host, cancel)
        redacted = self._redact(payload, host, cancel)
        if cancel and cancel.is_set():
            raise PassiveResearchError("أُلغيت المهمة")
        return self.evidence_store.save(
            redacted, kind="passive_ct_summary", tool_name="crt.sh", tool_version=TOOL_VERSION,
            program_id=program_id, asset_host=host, source_url=CRT_SH_ENDPOINT,
            capability_id=capability_id, sensitivity="redacted",
            metadata={"review_required": True, "source": "crt.sh"},
        )

    def search_many(self, targets: Iterable[str], *, cancel: threading.Event | None = None,
                    max_concurrency: int = DEFAULT_MAX_CONCURRENCY, **kwargs: Any) -> list[dict[str, Any]]:
        """Bounded concurrent lookups; cancellation is cooperative and fail-closed."""
        if max_concurrency < 1 or max_concurrency > DEFAULT_MAX_CONCURRENCY:
            raise ValueError("التزامن الأقصى يجب أن يكون بين 1 و4")
        # Consume at most one item beyond the supported limit.  A plain list()
        # would exhaust an arbitrary/infinite iterable before checking its size.
        target_list = list(islice(targets, 101))
        if len(target_list) > 100:
            raise ValueError("لا يمكن جمع أكثر من 100 أصل في طلب واحد")
        results: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max_concurrency, thread_name_prefix="nubl-passive") as pool:
            futures = [pool.submit(self.search, target, cancel=cancel, **kwargs) for target in target_list]
            for future in as_completed(futures):
                if cancel and cancel.is_set():
                    for pending in futures:
                        pending.cancel()
                    raise PassiveResearchError("أُلغيت المهمة")
                results.append(future.result())
        return results
