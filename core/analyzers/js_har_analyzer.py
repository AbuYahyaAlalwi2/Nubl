import hashlib
import json
from pathlib import Path

from core.agents.har_analyzer import LocalHarAnalyzer
from core.agents.js_analyzer import StaticJavaScriptAnalyzer


MAX_HAR_BYTES = 10 * 1024 * 1024


class JSHarAnalyzer:
    VERSION = "1.0"

    def __init__(
        self,
        db=None,
        program_id=None,
        js_analyzer=None,
        har_analyzer=None,
    ):
        self.db = db
        self.program_id = program_id
        self.js_analyzer = js_analyzer or StaticJavaScriptAnalyzer()
        self.har_analyzer = har_analyzer or LocalHarAnalyzer()

    def analyze_file(self, source_path):
        path = Path(source_path)
        extension = path.suffix.lower()
        if extension in {".js", ".mjs", ".cjs"}:
            limit = self.js_analyzer.MAX_SOURCE_BYTES
        elif extension == ".har":
            limit = MAX_HAR_BYTES
        else:
            raise ValueError("يسمح بملفات JS/MJS/CJS وHAR فقط.")
        if not path.is_file():
            raise ValueError("ملف التحليل غير موجود.")
        if path.stat().st_size > limit:
            raise ValueError("ملف التحليل يتجاوز الحد الأقصى.")
        with path.open("rb") as source_file:
            raw_bytes = source_file.read(limit + 1)
        if len(raw_bytes) > limit:
            raise ValueError("ملف التحليل تجاوز الحد الأقصى أثناء القراءة.")
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        source_hash = hashlib.sha256(raw_bytes).hexdigest()

        try:
            if extension in {".js", ".mjs", ".cjs"}:
                result = self.js_analyzer.analyze_text(text, path.name)
                result["source_sha256"] = source_hash
                result["analyzer_version"] = self.VERSION
            else:
                document = json.loads(text)
                result = self.analyze_har_document(
                    document,
                    raw_text=text,
                    source_name=path.name,
                    source_sha256=source_hash,
                )
        except (json.JSONDecodeError, RecursionError, ValueError) as error:
            self._record_audit(
                path.name,
                extension.lstrip("."),
                source_hash,
                {},
                status="failed",
            )
            if isinstance(error, json.JSONDecodeError):
                raise ValueError("ملف HAR غير صالح: {}".format(error.msg)) from error
            if isinstance(error, RecursionError):
                raise ValueError("بنية ملف التحليل متداخلة أكثر من الحد.") from error
            raise
        self._record_audit(path.name, extension.lstrip("."), source_hash, result)
        if self.db is not None and self.program_id is not None:
            kind = "javascript" if extension in {".js", ".mjs", ".cjs"} else "har"
            result["artifact_id"] = self.db.add_analysis_artifact(
                self.program_id,
                kind,
                path.name,
                source_hash,
                result,
            )
        return result

    def analyze(self, document, raw_text=""):
        source_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        result = self.analyze_har_document(
            document,
            raw_text=raw_text,
            source_sha256=source_hash,
        )
        self._record_audit("imported HAR", "har", source_hash, result)
        if self.db is not None and self.program_id is not None:
            result["artifact_id"] = self.db.add_analysis_artifact(
                self.program_id,
                "har",
                result.get("source", "imported HAR"),
                source_hash,
                result,
            )
        return result

    def analyze_har_document(
        self,
        document,
        raw_text="",
        source_name="imported HAR",
        source_sha256="",
    ):
        result = self.har_analyzer.analyze(document, raw_text=raw_text)
        result["source"] = Path(source_name).name
        if source_sha256:
            result["source_sha256"] = source_sha256
        return result

    def _record_audit(
        self,
        filename,
        source_format,
        source_hash,
        result,
        status="completed",
    ):
        if self.db is None:
            return
        candidate_count = len(
            result.get("observations", result.get("endpoint_candidates", []))
        )
        self.db.record_audit(
            "analyze",
            "local_source",
            source_hash,
            json.dumps(
                {
                    "filename": Path(filename).name,
                    "format": source_format,
                    "source_sha256": source_hash,
                    "candidate_count": candidate_count,
                    "network_requests_made": 0,
                    "status": status,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
