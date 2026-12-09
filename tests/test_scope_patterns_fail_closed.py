from datetime import datetime, timedelta, timezone

import pytest

from nubl.core.scope import ScopeDenied, ScopeEnforcer


@pytest.mark.parametrize("field", ["allowed_hosts", "excluded_hosts"])
def test_rejects_invalid_pattern_after_valid_match(field):
    now = datetime.now(timezone.utc)
    cap = {
        "status": "active", "approved": True, "category": "active-safe",
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(minutes=1)).isoformat(),
        "allowed_actions": ["http_get"], "allowed_hosts": ["*.example.test"],
        "excluded_hosts": [], "source_url": "https://example.test/policy",
        "max_rps": 1, "max_concurrency": 1,
    }
    # The first entry matches for allowed_hosts; invalid later entries must
    # still invalidate the capability rather than being skipped by any().
    cap[field] = ["*.example.test", "http://invalid/path"]

    class FakeDatabase:
        def get_capability(self, _capability_id):
            return cap

    with pytest.raises(ScopeDenied):
        ScopeEnforcer(FakeDatabase()).require("cap", "api.example.test", "http_get")
