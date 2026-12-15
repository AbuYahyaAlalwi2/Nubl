import difflib
import hashlib
import json
import re
from urllib.parse import urlsplit, urlunsplit

from dataset_exporter import redact_text


class LocalDeduplicator:
    VERSION = "1.0"
    MAX_TEXT_BYTES = 1_000_000

    def fingerprint(self, record):
        canonical = {
            "category": self._normalized_text(record.get("category", "")),
            "title": self._normalized_text(record.get("title", "")),
            "location": self._normalized_location(record.get("location", "")),
        }
        payload = json.dumps(canonical, ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def annotate(self, records, previous_records=()):
        seen = {}
        for previous in previous_records:
            fingerprint = previous.get("fingerprint") or self.fingerprint(previous)
            seen.setdefault(fingerprint, previous.get("source_import_id"))

        result = []
        for record in records:
            item = dict(record)
            fingerprint = self.fingerprint(item)
            duplicate_import = seen.get(fingerprint)
            item.update({
                "fingerprint": fingerprint,
                "duplicate": fingerprint in seen,
                "duplicate_of_import": duplicate_import,
                "confidence": item.get("confidence", "low"),
                "verification_status": "unverified_import",
                "status": "candidate",
            })
            result.append(item)
            seen.setdefault(fingerprint, None)
        return result

    def compare_saved_responses(self, baseline, probe):
        if not isinstance(baseline, str) or not isinstance(probe, str):
            raise ValueError("الاستجابتان المحفوظتان يجب أن تكونا نصاً.")
        if max(len(baseline.encode("utf-8")), len(probe.encode("utf-8"))) > self.MAX_TEXT_BYTES:
            raise ValueError("الاستجابة تتجاوز حد المقارنة المحلية.")
        baseline_hash = hashlib.sha256(baseline.encode("utf-8")).hexdigest()
        probe_hash = hashlib.sha256(probe.encode("utf-8")).hexdigest()
        changed = baseline_hash != probe_hash
        diff = "\n".join(difflib.unified_diff(
            redact_text(baseline).splitlines(),
            redact_text(probe).splitlines(),
            fromfile="saved-baseline",
            tofile="saved-probe",
            lineterm="",
        ))
        return {
            "status": "changed_candidate" if changed else "unchanged",
            "confidence": "low",
            "verification_status": "offline_diff_only_human_review_required",
            "baseline_sha256": baseline_hash,
            "probe_sha256": probe_hash,
            "diff": diff[:20_000],
            "network_requests_made": 0,
        }

    @staticmethod
    def _normalized_text(value):
        text = redact_text(str(value)).casefold().strip()
        return re.sub(r"\s+", " ", text)[:2000]

    @classmethod
    def _normalized_location(cls, value):
        value = str(value).strip()
        try:
            parsed = urlsplit(value)
        except ValueError:
            return cls._normalized_text(value)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            path = re.sub(r"/+", "/", parsed.path or "/")
            return urlunsplit((parsed.scheme.lower(), parsed.hostname.lower(), path, "", ""))
        return cls._normalized_text(value)
