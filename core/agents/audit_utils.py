import hashlib
import json


def canonical_sha256(value):
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def audit_agent_operation(
    db,
    agent_name,
    version,
    action,
    input_payload,
    output_payload=None,
    status="completed",
    network_requests_made=0,
):
    if (
        isinstance(network_requests_made, bool)
        or not isinstance(network_requests_made, int)
        or not 0 <= network_requests_made <= 100
    ):
        raise ValueError("عدد طلبات الشبكة المسجلة غير صالح.")
    input_hash = canonical_sha256(input_payload)
    output_hash = (
        canonical_sha256(output_payload)
        if output_payload is not None
        else ""
    )
    details = {
        "agent": agent_name,
        "version": version,
        "status": status,
        "input_sha256": input_hash,
        "output_sha256": output_hash,
        "network_requests_made": network_requests_made,
    }
    db.record_audit(
        action,
        "analysis_agent",
        input_hash,
        json.dumps(details, ensure_ascii=False, sort_keys=True),
    )
    return {
        "input_sha256": input_hash,
        "output_sha256": output_hash,
    }
