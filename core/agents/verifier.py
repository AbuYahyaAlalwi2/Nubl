import hashlib
import difflib
from pathlib import Path


MAX_FIXTURE_BYTES = 1_000_000


class LocalFixtureVerifier:
    def __init__(self, fixture_root):
        self.fixture_root = Path(fixture_root).resolve()
        self.fixture_root.mkdir(parents=True, exist_ok=True)

    def _read_fixture(self, path):
        candidate = Path(path).resolve()
        try:
            candidate.relative_to(self.fixture_root)
        except ValueError as error:
            raise PermissionError("يقبل المدقق ملفات fixtures محلية فقط.") from error
        if not candidate.is_file():
            raise ValueError("ملف fixture غير موجود.")
        if candidate.stat().st_size > MAX_FIXTURE_BYTES:
            raise ValueError("ملف fixture يتجاوز الحد الأقصى.")
        content = candidate.read_bytes()
        return content, hashlib.sha256(content).hexdigest()

    def compare(self, baseline_path, probe_path, expected_marker):
        if not isinstance(expected_marker, str) or not expected_marker:
            raise ValueError("علامة التحقق المحلية مطلوبة.")
        baseline, baseline_hash = self._read_fixture(baseline_path)
        probe, probe_hash = self._read_fixture(probe_path)
        baseline_text = baseline.decode("utf-8", errors="replace")
        probe_text = probe.decode("utf-8", errors="replace")
        diff = "\n".join(
            difflib.unified_diff(
                baseline_text.splitlines(),
                probe_text.splitlines(),
                fromfile="baseline-local-fixture",
                tofile="probe-local-fixture",
                lineterm="",
            )
        )
        marker_present = expected_marker in probe_text
        changed = baseline_hash != probe_hash
        return {
            "status": "candidate" if changed and marker_present else "inconclusive",
            "verification_status": "local_fixture_only_human_review_required",
            "baseline_sha256": baseline_hash,
            "probe_sha256": probe_hash,
            "baseline_size": len(baseline),
            "probe_size": len(probe),
            "expected_marker_present": marker_present,
            "response_changed": changed,
            "diff": diff[:20_000],
            "network_requests_made": 0,
        }
