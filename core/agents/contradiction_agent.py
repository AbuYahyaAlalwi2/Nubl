import re
import sqlite3
from urllib.parse import urlsplit

from core.agents.audit_utils import audit_agent_operation, canonical_sha256
from core.agents.policy_scope_guard import ImportedPolicyScopeAgent
from core.model_router import ModelRouter
from dataset_exporter import redact_text


_PATH_PATTERN = re.compile(r"(?<![A-Za-z0-9])/(?:[A-Za-z0-9._~!$&'()*+,;=:@%-]+/?)+")
_SENSITIVE_PATH_PARTS = {
    "account",
    "admin",
    "billing",
    "debug",
    "internal",
    "permission",
    "role",
    "user",
}


class PolicyContradictionAgent:
    VERSION = "1.0"
    MAX_OBSERVATIONS = 500
    MAX_POLICY_BYTES = 2_000_000

    def __init__(self, scope_agent=None, model_router=None):
        self.scope_agent = scope_agent or ImportedPolicyScopeAgent()
        self.model_router = model_router or ModelRouter()

    def analyze_program(
        self,
        db,
        program_id,
        local_observations=(),
        ai_enrichment=False,
        model_enricher=None,
    ):
        payload = {
            "program_id": program_id,
            "ai_enrichment_requested": ai_enrichment is True,
        }
        try:
            if not isinstance(ai_enrichment, bool):
                raise ValueError("خيار إثراء النموذج غير صالح.")
            if not isinstance(local_observations, (list, tuple)):
                raise ValueError("قائمة الملاحظات المحلية غير صالحة.")
            if len(local_observations) > self.MAX_OBSERVATIONS:
                raise ValueError("عدد الملاحظات المحلية يتجاوز الحد المسموح.")
            payload["observations_sha256"] = canonical_sha256(local_observations)
            policies = db.policies(program_id)
            if not policies:
                raise ValueError("لا توجد سياسة محفوظة لهذا البرنامج.")
            policy = policies[0]
            policy_text = policy["content"]
            if len(policy_text.encode("utf-8")) > self.MAX_POLICY_BYTES:
                raise ValueError("نص السياسة يتجاوز حد التحليل المحلي.")

            scoped = self.scope_agent.assess_program_imports(db, program_id)
            scope_context = self.scope_agent.scope_guard.prepare_program_context(
                program_id,
                db,
            )
            eligible_ids = {
                item["record_id"]
                for item in scoped["eligible_records"]
            }
            scope_status_by_id = {
                item["record_id"]: item["scope_decision"]["status"]
                for group in (
                    scoped["eligible_records"],
                    scoped["isolated_out_of_scope"],
                    scoped["review_required"],
                )
                for item in group
            }
            imported = [
                dict(record, scope_decision={
                    "status": scope_status_by_id[record["record_id"]]
                })
                for record in db.scan_import_records(
                    program_id=program_id,
                    limit=self.scope_agent.MAX_RECORDS,
                )
                if record["record_id"] in eligible_ids
            ]
            observations = [
                self._observation_from_import(record)
                for record in imported
            ]
            artifacts = db.analysis_artifacts(
                program_id,
                kinds=("javascript", "har"),
                limit=100,
            )
            for artifact in artifacts:
                observations.extend(
                    self._observations_from_artifact(
                        artifact,
                        db,
                        scope_context,
                    )
                )
            local = [
                self._validate_local_observation(item)
                for item in local_observations
            ]
            for observation in local:
                observation["scope_status"] = self._scope_status(
                    observation.get("location", ""),
                    program_id,
                    db,
                    scope_context,
                )
            observations.extend(
                observation
                for observation in local
                if observation["scope_status"] == "recorded_in_scope"
            )
            scoped_observations = [
                observation
                for observation in observations
                if observation["scope_status"] == "recorded_in_scope"
            ]
            ignored_unscoped = (
                scoped["counts"]["isolated_out_of_scope"]
                + scoped["counts"]["review_required"]
                + sum(
                    1 for observation in observations
                    if observation["scope_status"] != "recorded_in_scope"
                )
                + sum(
                    1 for observation in local
                    if observation["scope_status"] != "recorded_in_scope"
                )
            )
            candidates = self._find_candidates(policy_text, scoped_observations)
            task_type = self.model_router.classify_task(
                "حلل التناقضات واقترح فرضيات من السياسة والملاحظات المحلية"
            )
            ai_result = self._enrich_candidates(
                ai_enrichment,
                model_enricher,
                policy_text,
                candidates,
            )
            result = {
                "program_id": program_id,
                "policy_id": policy["id"],
                "policy_sha256": policy["sha256"],
                "analysis_artifacts": len(artifacts),
                "ignored_unscoped_observations": ignored_unscoped,
                "candidates": candidates,
                "candidate_count": len(candidates),
                "verification_status": "rule_based_hypotheses_human_review_required",
                "ai_assisted_notes": ai_result,
                "model_routing": {
                    "task_type": task_type,
                    "provider": ai_result.get("provider", "not_invoked"),
                    "reason": (
                        "يظل التحليل القواعدي هو الأساس. لا يُرسل ملخص "
                        "التصنيفات المنقح إلا بموافقة بشرية منفصلة."
                    ),
                },
                "network_requests_made": ai_result.get(
                    "model_requests_attempted",
                    0,
                ),
                "target_network_requests_made": 0,
                "model_requests_attempted": ai_result.get(
                    "model_requests_attempted",
                    0,
                ),
            }
            audit_hashes = audit_agent_operation(
                db,
                "contradiction_agent",
                self.VERSION,
                "semantic_analysis",
                {
                    **payload,
                    "policy_sha256": policy["sha256"],
                    "source_fingerprints": [
                        record.get("fingerprint", "")
                        for record in imported
                    ],
                    "analysis_artifacts": [
                        {
                            "id": item["id"],
                            "source_sha256": item["source_sha256"],
                            "result_sha256": item["result_sha256"],
                        }
                        for item in artifacts
                    ],
                },
                result,
                network_requests_made=result["network_requests_made"],
            )
            result["audit_sha256"] = audit_hashes["output_sha256"]
            return result
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError) as error:
            audit_agent_operation(
                db,
                "contradiction_agent",
                self.VERSION,
                "semantic_analysis",
                payload,
                {"error_type": type(error).__name__},
                status="failed",
            )
            raise

    @staticmethod
    def _enrich_candidates(
        approved,
        model_enricher,
        policy_text,
        candidates,
    ):
        if not approved:
            return {
                "status": "not_requested",
                "model_requests_attempted": 0,
            }
        if model_enricher is None:
            return {
                "status": "unavailable",
                "reason": "لم يُهيأ مزود إثراء للنموذج.",
                "model_requests_attempted": 0,
            }
        normalized_policy = " ".join(policy_text.casefold().split())
        payload = {
            "policy_signals": {
                "authentication_required": any(
                    phrase in normalized_policy
                    for phrase in (
                        "authentication required",
                        "must be authenticated",
                        "must log in",
                        "must be logged in",
                        "تسجيل الدخول مطلوب",
                        "يجب تسجيل الدخول",
                        "يتطلب المصادقة",
                    )
                ),
                "csp_required": bool(re.search(
                    r"(?:content-security-policy|\bcsp\b)[^.\n]{0,80}"
                    r"(?:must|required|is required|should|يجب|مطلوب)"
                    r"|(?:must|required|is required|should|يجب|مطلوب)"
                    r"[^.\n]{0,80}(?:content-security-policy|\bcsp\b)",
                    normalized_policy,
                    re.IGNORECASE,
                )),
                "admin_feature_excluded": bool(re.search(
                    r"(?:no|not supported|not offered|does not support|"
                    r"غير مدعوم|لا يدعم|غير متاح|مستثنى)[^.\n]{0,80}admin",
                    normalized_policy,
                    re.IGNORECASE,
                )),
            },
            "candidate_types": sorted({
                item["type"]
                for item in candidates
                if isinstance(item.get("type"), str)
            }),
        }
        return model_enricher("hypothesis_suggestions", payload)

    @staticmethod
    def _observation_from_import(record):
        details = record
        return {
            "source": "scan_import",
            "source_sha256": record.get("source_sha256", ""),
            "fingerprint": record.get("fingerprint", ""),
            "title": redact_text(str(details.get("title", "")))[:300],
            "description": redact_text(str(details.get("description", "")))[:2_000],
            "category": redact_text(str(details.get("category", "")))[:256],
            "location": redact_text(str(details.get("location", "")))[:2_048],
            "scope_status": record.get("scope_decision", {}).get(
                "status",
                "not_assessed",
            ),
        }

    def _observations_from_artifact(self, artifact, db, scope_context):
        result = artifact["result"]
        candidates = []
        for endpoint in result.get("endpoint_candidates", []):
            if isinstance(endpoint, dict):
                candidates.append({
                    "title": "JavaScript endpoint candidate",
                    "description": "ملاحظة مستخرجة ساكناً من JavaScript.",
                    "category": "javascript_endpoint",
                    "location": endpoint.get("candidate", ""),
                })
        for route in result.get("route_candidates", []):
            if isinstance(route, str):
                candidates.append({
                    "title": "JavaScript route candidate",
                    "description": "مسار واجهة مستخرج ساكناً.",
                    "category": "javascript_route",
                    "location": route,
                })
        for item in result.get("observations", []):
            if isinstance(item, dict):
                candidates.append({
                    "title": item.get("title", "HAR observation"),
                    "description": item.get("description", ""),
                    "category": item.get("category", "har_observation"),
                    "location": item.get("location", ""),
                })
        for item in result.get("endpoints", []):
            if isinstance(item, dict):
                candidates.append({
                    "title": "HAR endpoint candidate",
                    "description": "نقطة نهاية محفوظة في HAR محلي.",
                    "category": "har_endpoint",
                    "location": item.get("url", ""),
                })

        output = []
        for candidate in candidates[:2_000]:
            location = candidate["location"]
            status = self._scope_status(
                location,
                artifact["program_id"],
                db,
                scope_context,
            )
            output.append({
                "source": "analysis_artifact",
                "source_sha256": artifact["source_sha256"],
                "fingerprint": artifact["result_sha256"],
                "title": redact_text(str(candidate["title"]))[:300],
                "description": redact_text(str(candidate["description"]))[:2_000],
                "category": redact_text(str(candidate["category"]))[:256],
                "location": redact_text(str(location))[:2_048],
                "scope_status": status,
            })
        return output

    def _scope_status(self, location, program_id, db, context):
        if not isinstance(location, str) or not location:
            return "not_assessed"
        try:
            parsed = urlsplit(location)
        except ValueError:
            return "review_required"
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return "not_assessed"
        try:
            return self.scope_agent.scope_guard.check_url(
                program_id,
                location,
                db,
                context=context,
            )["status"]
        except ValueError:
            return "review_required"

    @staticmethod
    def _validate_local_observation(item):
        if not isinstance(item, dict):
            raise ValueError("كل ملاحظة محلية يجب أن تكون object.")
        allowed = {"title", "description", "category", "location", "kind"}
        if set(item) - allowed:
            raise ValueError("الملاحظة المحلية تحتوي حقولاً غير مسموحة.")
        observation = {}
        for key in allowed:
            value = item.get(key, "")
            if not isinstance(value, str) or len(value) > 4_096:
                raise ValueError("حقل الملاحظة المحلية غير صالح.")
            observation[key] = redact_text(value)
        observation.update({
            "source": "local_analysis",
            "scope_status": "not_assessed",
        })
        return observation

    @staticmethod
    def _find_candidates(policy_text, observations):
        policy_normalized = " ".join(policy_text.casefold().split())
        has_auth_requirement = any(
            phrase in policy_normalized
            for phrase in (
                "authentication required",
                "must be authenticated",
                "must log in",
                "must be logged in",
                "تسجيل الدخول مطلوب",
                "يجب تسجيل الدخول",
                "يتطلب المصادقة",
            )
        )
        requires_csp = bool(re.search(
            r"(?:content-security-policy|\bcsp\b)[^.\n]{0,80}"
            r"(?:must|required|is required|should|يجب|مطلوب)"
            r"|(?:must|required|is required|should|يجب|مطلوب)"
            r"[^.\n]{0,80}(?:content-security-policy|\bcsp\b)",
            policy_normalized,
            re.IGNORECASE,
        ))
        candidates = []
        seen = set()
        for observation in observations:
            text = " ".join(
                observation.get(key, "")
                for key in ("title", "description", "category", "location")
            )
            location = observation.get("location", "")
            try:
                parsed_location = urlsplit(location)
            except ValueError:
                parsed_location = None
            if (
                parsed_location is not None
                and parsed_location.scheme.lower() in {"http", "https"}
                and parsed_location.hostname
            ):
                paths = [parsed_location.path] if parsed_location.path else []
            elif isinstance(location, str) and location.startswith("/"):
                paths = [location]
            else:
                paths = _PATH_PATTERN.findall(text)
            for path in paths:
                normalized_path = re.sub(r"/+", "/", path).rstrip("/") or "/"
                path_key = normalized_path.casefold()
                if path_key in seen:
                    continue
                seen.add(path_key)
                segments = {
                    segment.casefold()
                    for segment in normalized_path.split("/")
                    if segment
                }
                if normalized_path.casefold() not in policy_normalized:
                    candidates.append({
                        "type": "undocumented_endpoint_candidate",
                        "location": normalized_path,
                        "reason": (
                            "المسار المرصود في بيانات محلية لم يظهر نصياً "
                            "في نسخة السياسة المحفوظة."
                        ),
                        "scope_status": observation["scope_status"],
                        "confidence": "low",
                        "source_fingerprint": observation.get("fingerprint", ""),
                    })
                denied_feature = any(
                    segment in segments
                    and re.search(
                        r"(?:no|not supported|not offered|does not support|"
                        r"غير مدعوم|لا يدعم|غير متاح|مستثنى)[^.\n]{0,80}"
                        + re.escape(segment),
                        policy_normalized,
                        re.IGNORECASE,
                    )
                    for segment in _SENSITIVE_PATH_PARTS
                )
                if denied_feature:
                    candidates.append({
                        "type": "policy_feature_conflict_candidate",
                        "location": normalized_path,
                        "reason": (
                            "النص المحفوظ يتضمن قيداً قد يتعارض مع ميزة "
                            "يشير إليها المسار؛ يلزم تحقق بشري."
                        ),
                        "scope_status": observation["scope_status"],
                        "confidence": "low",
                        "source_fingerprint": observation.get("fingerprint", ""),
                    })
            if has_auth_requirement and re.search(
                r"\b(?:unauthenticated|no authentication|public endpoint|"
                r"without login|دون مصادقة|بدون تسجيل الدخول)\b",
                text,
                re.IGNORECASE,
            ):
                location = observation.get("location", "")[:2_048]
                candidates.append({
                    "type": "authentication_policy_mismatch_candidate",
                    "location": location,
                    "reason": (
                        "السياسة تشير إلى اشتراط المصادقة بينما تصف الملاحظة "
                        "محلياً نقطة عامة؛ لم يحدث تحقق شبكي."
                    ),
                    "scope_status": observation["scope_status"],
                    "confidence": "low",
                    "source_fingerprint": observation.get("fingerprint", ""),
                })
            if (
                requires_csp
                and "missing_csp" in observation.get("category", "").casefold()
            ):
                candidates.append({
                    "type": "header_policy_mismatch_candidate",
                    "location": observation.get("location", "")[:2_048],
                    "reason": (
                        "السياسة المحفوظة تطلب CSP بينما تحليل الترويسات "
                        "المحفوظة لم يجدها؛ يلزم تحقق بشري."
                    ),
                    "scope_status": observation["scope_status"],
                    "confidence": "low",
                    "source_fingerprint": observation.get("fingerprint", ""),
                })
        return candidates


ContradictionAgent = PolicyContradictionAgent
