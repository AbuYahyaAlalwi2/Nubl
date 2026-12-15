import csv
import hashlib
import io
import json
import re
from pathlib import Path

from core.agents.deduplicator import LocalDeduplicator
from core.agents.har_analyzer import LocalHarAnalyzer
from core.analyzers.js_har_analyzer import JSHarAnalyzer
from core.agents.scope_guard import PolicyScopeGuard
from core.analyzers.secret_detector import detect_secret_patterns
from dataset_exporter import redact_text


MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_RECORDS = 5_000
MAX_RESPONSE_COMPARISON_BYTES = 1_000_000
FORMATS = {
    ".json": "json",
    ".sarif": "sarif",
    ".csv": "csv",
    ".har": "har",
}


class ScanImporter:
    VERSION = "1.0"

    def __init__(self, har_analyzer=None, deduplicator=None):
        self.har_analyzer = har_analyzer or JSHarAnalyzer()
        self.deduplicator = deduplicator or LocalDeduplicator()

    def import_file(self, db, program_id, source_path):
        path = Path(source_path)
        source_format = FORMATS.get(path.suffix.lower())
        if source_format is None:
            raise ValueError("يسمح باستيراد JSON وSARIF وCSV وHAR فقط.")
        if not path.is_file():
            raise ValueError("ملف الاستيراد غير موجود.")
        if path.stat().st_size > MAX_IMPORT_BYTES:
            raise ValueError("ملف الاستيراد يتجاوز الحد الأقصى (10 MiB).")
        with path.open("rb") as source:
            raw_bytes = source.read(MAX_IMPORT_BYTES + 1)
        if len(raw_bytes) > MAX_IMPORT_BYTES:
            raise ValueError("ملف الاستيراد تجاوز الحد الأقصى أثناء القراءة.")
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError("يجب أن يكون ملف الاستيراد نص UTF-8.") from error
        if not text.strip():
            raise ValueError("ملف الاستيراد فارغ.")

        source_hash = hashlib.sha256(raw_bytes).hexdigest()
        db.record_audit(
            "import_attempt",
            "scan_source",
            source_hash,
            json.dumps(
                {
                    "program_id": program_id,
                    "source_filename": path.name,
                    "source_format": source_format,
                    "source_sha256": source_hash,
                    "size_bytes": len(raw_bytes),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        if source_format in {"json", "sarif", "har"}:
            try:
                document = json.loads(text)
            except (json.JSONDecodeError, RecursionError) as error:
                reason = error.msg if isinstance(error, json.JSONDecodeError) else str(error)
                raise ValueError("ملف JSON غير صالح: {}".format(reason)) from error
            if source_format == "har" or self._is_har(document):
                analysis = self.har_analyzer.analyze(document, raw_text=text)
                records = analysis["observations"]
                source_format = "har"
            elif source_format == "sarif":
                records = self._parse_sarif(document)
            else:
                records = self._parse_json(document)
        else:
            records = self._parse_csv(text)
        if source_format != "har":
            records.extend(self._secret_observations(text))
        if len(records) > MAX_RECORDS:
            raise ValueError("عدد السجلات المستخرجة يتجاوز الحد الأقصى.")

        scope_guard = PolicyScopeGuard()
        scope_context = scope_guard.prepare_program_context(program_id, db)
        for record in records:
            location = record.get("location", "")
            if isinstance(location, str) and location.startswith(("http://", "https://")):
                try:
                    record["scope_assessment"] = scope_guard.check_url(
                        program_id,
                        location,
                        db,
                        context=scope_context,
                    )
                except ValueError:
                    record["scope_assessment"] = {
                        "status": "manual_review_required",
                        "authorization_confirmed": False,
                        "human_review_required": True,
                        "network_requests_made": 0,
                    }
            else:
                record["scope_assessment"] = {
                    "status": "not_assessed",
                    "authorization_confirmed": False,
                    "human_review_required": True,
                    "network_requests_made": 0,
                }
        previous = db.scan_import_records(program_id=program_id)
        annotated = self.deduplicator.annotate(records, previous)
        import_id = db.add_scan_import(
            program_id=program_id,
            source_filename=path.name,
            source_format=source_format,
            source_sha256=source_hash,
            size_bytes=len(raw_bytes),
            records=annotated,
        )
        return {
            "import_id": import_id,
            "source_format": source_format,
            "source_sha256": source_hash,
            "records_imported": len(annotated),
            "duplicates": sum(item["duplicate"] for item in annotated),
            "verification_status": "unverified_import_human_review_required",
            "network_requests_made": 0,
            "records_preview": [
                {
                    "title": item["title"],
                    "category": item["category"],
                    "location": item["location"],
                    "confidence": item["confidence"],
                    "duplicate": item["duplicate"],
                    "scope_status": item["scope_assessment"]["status"],
                }
                for item in annotated[:20]
            ],
        }

    @staticmethod
    def _is_har(document):
        return (
            isinstance(document, dict)
            and isinstance(document.get("log"), dict)
            and isinstance(document["log"].get("entries"), list)
        )

    def _parse_json(self, document):
        if isinstance(document, list):
            source_records = document
        elif isinstance(document, dict):
            source_records = None
            for key in ("results", "findings", "issues", "vulnerabilities", "alerts"):
                value = document.get(key)
                if isinstance(value, list):
                    source_records = value
                    break
            if source_records is None:
                if self._looks_like_record(document):
                    source_records = [document]
                else:
                    raise ValueError(
                        "JSON لا يحتوي على قائمة نتائج معروفة أو سجل قابل للتحليل."
                    )
        else:
            raise ValueError("JSON يجب أن يكون object أو array.")
        return self._normalize_records(source_records, "json")

    def _parse_sarif(self, document):
        if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
            raise ValueError("ملف SARIF يجب أن يحتوي على runs.")
        records = []
        for run in document["runs"]:
            if not isinstance(run, dict):
                continue
            tool = run.get("tool") or {}
            if not isinstance(tool, dict):
                tool = {}
            driver = tool.get("driver") or {}
            if not isinstance(driver, dict):
                driver = {}
            rule_items = driver.get("rules") or []
            if not isinstance(rule_items, list):
                rule_items = []
            rules = {
                item.get("id"): item
                for item in rule_items
                if isinstance(item, dict) and isinstance(item.get("id"), str)
            }
            results = run.get("results") or []
            if not isinstance(results, list):
                continue
            for result in results:
                if not isinstance(result, dict):
                    continue
                rule_id = result.get("ruleId", "")
                if not isinstance(rule_id, str):
                    rule_id = ""
                rule = rules.get(rule_id, {})
                message = result.get("message") or {}
                locations = result.get("locations") or []
                location = ""
                line_number = None
                if locations and isinstance(locations[0], dict):
                    physical = locations[0].get("physicalLocation") or {}
                    if isinstance(physical, dict):
                        artifact = physical.get("artifactLocation") or {}
                        region = physical.get("region") or {}
                        if isinstance(artifact, dict):
                            location = artifact.get("uri", "")
                        if isinstance(region, dict):
                            line_number = region.get("startLine")
                short_description = rule.get("shortDescription") or {}
                if not isinstance(short_description, dict):
                    short_description = {}
                records.append({
                    "title": short_description.get("text")
                    or rule_id or "SARIF result",
                    "description": (
                        message.get("text", "")
                        if isinstance(message, dict)
                        else message if isinstance(message, str) else ""
                    ),
                    "location": location,
                    "line_number": line_number,
                    "category": rule_id,
                    "severity": result.get("level", ""),
                })
                if len(records) > MAX_RECORDS:
                    raise ValueError("SARIF يتجاوز حد عدد النتائج.")
        return self._normalize_records(records, "sarif")

    def _parse_csv(self, text):
        try:
            reader = csv.DictReader(io.StringIO(text))
            headers = reader.fieldnames or []
            if not headers:
                raise ValueError("ملف CSV لا يحتوي على عناوين أعمدة.")
            if any(not isinstance(header, str) for header in headers):
                raise ValueError("عناوين أعمدة CSV غير صالحة.")
            normalized_headers = {header.strip().lower() for header in headers}
            if not normalized_headers.intersection({
                "title", "name", "issue", "finding", "url", "uri",
                "endpoint", "description", "message", "severity", "rule",
            }):
                raise ValueError("CSV لا يحتوي على أعمدة نتائج معروفة.")
            rows = []
            for index, row in enumerate(reader):
                if index >= MAX_RECORDS:
                    raise ValueError("CSV يتجاوز حد عدد السجلات.")
                rows.append({
                    str(key).strip().lower(): value
                    for key, value in row.items()
                    if key is not None
                })
        except csv.Error as error:
            raise ValueError("تعذر تحليل CSV: {}".format(error)) from error
        return self._normalize_records(rows, "csv")

    def _normalize_records(self, source_records, source_format):
        if not isinstance(source_records, list):
            raise ValueError("قائمة النتائج غير صالحة.")
        if len(source_records) > MAX_RECORDS:
            raise ValueError("عدد النتائج يتجاوز الحد الأقصى.")
        output = []
        for record in source_records:
            if not isinstance(record, dict):
                continue
            title = self._first_text(
                record, ("title", "name", "issue", "finding", "ruleId", "rule")
            )
            description = self._first_text(
                record, ("description", "message", "details", "summary")
            )
            location = self._first_text(
                record, ("url", "uri", "endpoint", "target", "path")
            )
            severity = self._first_text(
                record, ("severity", "level", "risk", "priority")
            )
            category = self._first_text(
                record, ("category", "type", "ruleId", "rule")
            )
            line_number = record.get("line_number", record.get("line"))
            if not any((title, description, location, category)):
                continue
            normalized = {
                "category": self._safe_text(category, 256),
                "title": self._safe_text(title or category or "نتيجة مستوردة", 300),
                "description": self._safe_text(description, 4_000),
                "location": self._safe_location(location),
                "severity": self._safe_text(severity, 64),
                "source_format": source_format,
                "confidence": "low",
                "status": "candidate",
                "verification_status": "unverified_import",
            }
            response_comparison = self._compare_saved_response_pair(record)
            if response_comparison is not None:
                normalized["saved_response_comparison"] = response_comparison
            if (
                isinstance(line_number, int)
                and not isinstance(line_number, bool)
                and 1 <= line_number <= 2_147_483_647
            ):
                normalized["line_number"] = line_number
            output.append(normalized)
        return output

    @staticmethod
    def _compare_saved_response_pair(record):
        baseline = record.get("baseline_response")
        probe = record.get("probe_response")
        if not isinstance(baseline, str) or not isinstance(probe, str):
            return None
        if max(
            len(baseline.encode("utf-8", errors="replace")),
            len(probe.encode("utf-8", errors="replace")),
        ) > MAX_RESPONSE_COMPARISON_BYTES:
            return {"status": "skipped_too_large"}
        baseline_safe = re.sub(
            r"\s+",
            " ",
            redact_text(baseline),
        ).strip().casefold()
        probe_safe = re.sub(
            r"\s+",
            " ",
            redact_text(probe),
        ).strip().casefold()
        baseline_hash = hashlib.sha256(
            baseline_safe.encode("utf-8", errors="replace")
        ).hexdigest()
        probe_hash = hashlib.sha256(
            probe_safe.encode("utf-8", errors="replace")
        ).hexdigest()
        return {
            "status": "identical" if baseline_hash == probe_hash else "different",
            "baseline_sha256": baseline_hash,
            "probe_sha256": probe_hash,
        }

    @staticmethod
    def _looks_like_record(document):
        return bool(set(document).intersection({
            "title", "name", "issue", "finding", "ruleId", "description",
            "message", "url", "uri", "endpoint", "target",
        }))

    @staticmethod
    def _first_text(record, names):
        for name in names:
            value = record.get(name)
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, dict):
                nested = value.get("text") or value.get("message")
                if isinstance(nested, str) and nested.strip():
                    return nested.strip()
        return ""

    @staticmethod
    def _safe_text(value, limit):
        return redact_text(value).replace("\x00", "")[:limit]

    @classmethod
    def _safe_location(cls, value):
        value = cls._safe_text(value, 2048)
        if value.startswith(("http://", "https://")):
            safe, _parameter_names = LocalHarAnalyzer._safe_url(value)
            return safe
        return value

    @staticmethod
    def _secret_observations(text):
        return [
            {
                "category": "possible_secret_in_import",
                "title": "نمط سر محتمل في الملف المستورد",
                "description": (
                    "كُشف نمط {} قرب السطر {}؛ لم تُعرض القيمة."
                ).format(item["category"], item["line_number"]),
                "location": "line:{}".format(item["line_number"]),
                "source_format": "secret_detector",
                "confidence": "low",
                "status": "candidate",
                "verification_status": "unverified_pattern_match",
            }
            for item in detect_secret_patterns(text)
        ]
