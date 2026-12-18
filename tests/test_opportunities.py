import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from core.integrations.service import IntegrationOperationError
from core.opportunities.constitution import (
    DEFAULT_PROFILE_ID,
    assess_asset_review,
    assess_candidate,
    classify_asset_type,
    default_profile,
    scope_sync_is_fresh,
    validate_profile,
)
from core.opportunities.discovery import (
    filter_candidate_summaries,
    parse_opportunity_query,
)
from core.opportunities.repository import OpportunityRepository
from core.opportunities.service import OpportunityService
from storage import SCHEMA_VERSION, Database


class _FakeIntegrationService:
    def __init__(self, programs):
        self.connector = type("Connector", (), {"integration_id": "hackerone"})()
        self._programs = programs
        self.connection = {
            "status": "connected",
            "last_test_at": "2026-12-16T00:00:00Z",
        }
        self.calls = 0
        self.selected_ids = []

    def status(self):
        return dict(self.connection)

    def available_programs(self):
        self.calls += 1
        return list(self._programs)

    def programs(self):
        return []

    def sync_selected_program(self, external_program_id):
        self.selected_ids.append(external_program_id)
        return {"programs_seen": 1}


class OpportunityConstitutionTests(unittest.TestCase):
    def test_default_profile_has_requested_weights_and_is_editable(self):
        profile = default_profile()
        self.assertEqual(
            profile["weights"],
            {
                "competition": 25,
                "scope_fit": 20,
                "novelty": 15,
                "authorization_clarity": 15,
                "rewards": 10,
                "ease": 10,
                "freshness": 5,
            },
        )
        self.assertEqual(sum(profile["weights"].values()), 100)
        profile["weights"]["competition"] = 20
        profile["weights"]["scope_fit"] = 25
        self.assertEqual(validate_profile(profile)["weights"]["scope_fit"], 25)

    def test_asset_review_prioritizes_only_fresh_verified_constitution_matches(self):
        now = datetime(2026, 12, 18, 2, 0, tzinfo=UTC)
        profile = default_profile()
        api = assess_asset_review(
            {
                "asset_identifier": "api.example.test",
                "asset_type": "rest_api",
                "scope_verification_status": "verified",
                "last_synced_at": now.isoformat(),
            },
            profile,
            now=now,
        )
        self.assertEqual(api["status"], "recommended")
        self.assertEqual(api["priority"], "high")
        self.assertEqual(api["confidence"], "high")
        self.assertEqual(api["scan_authorization_status"], "not_granted")
        web_only_profile = default_profile()
        web_only_profile["asset_types"] = ["web"]
        self.assertEqual(
            assess_asset_review(
                {
                    "asset_identifier": "api.example.test",
                    "asset_type": "rest_api",
                    "scope_verification_status": "verified",
                    "last_synced_at": now.isoformat(),
                },
                web_only_profile,
                now=now,
            )["status"],
            "not_prioritized",
        )

        domain = assess_asset_review(
            {
                "asset_identifier": "app.example.test",
                "scope_verification_status": "verified",
                "last_synced_at": now.isoformat(),
            },
            profile,
            now=now,
        )
        self.assertEqual(domain["classified_asset_type"], "domain")
        self.assertEqual(domain["matched_constitution_type"], "web")
        self.assertEqual(domain["priority"], "medium")
        self.assertEqual(domain["confidence"], "medium")
        self.assertEqual(domain["research_potential"], "asset_category_only")

        stale = assess_asset_review(
            {
                "asset_identifier": "api.example.test",
                "asset_type": "rest_api",
                "scope_verification_status": "verified",
                "last_synced_at": (now - timedelta(hours=24, seconds=1)).isoformat(),
            },
            profile,
            now=now,
        )
        self.assertEqual(stale["status"], "stale")
        self.assertFalse(stale["eligible_for_local_review"])
        self.assertIsNone(stale["priority"])

    def test_scope_freshness_rejects_missing_invalid_and_future_timestamps(self):
        now = datetime(2026, 12, 18, 2, 0, tzinfo=UTC)
        self.assertTrue(
            scope_sync_is_fresh(
                (now - timedelta(hours=24)).isoformat(),
                now=now,
            )
        )
        for timestamp in ("", "not-a-date", (now + timedelta(seconds=1)).isoformat()):
            self.assertFalse(scope_sync_is_fresh(timestamp, now=now))
        self.assertEqual(classify_asset_type("", "10.0.0.0/24")[0], "cidr")

    def test_invalid_or_incomplete_weights_are_rejected(self):
        profile = default_profile()
        profile["weights"]["competition"] = 26
        with self.assertRaises(ValueError):
            validate_profile(profile)
        profile = default_profile()
        profile["weights"].pop("novelty")
        with self.assertRaises(ValueError):
            validate_profile(profile)

    def test_missing_competition_is_unknown_and_never_grants_scan_authority(self):
        profile = default_profile()
        result = assess_candidate(
            {
                "integration_id": "hackerone",
                "external_program_id": "42",
                "name": "Research program",
                "access_status": "available",
                "provenance": {"source": "researcher API"},
            },
            profile,
        )
        self.assertIsNone(result["score"])
        self.assertIn("competition", result["unknown_criteria"])
        self.assertEqual(result["eligibility"]["status"], "needs_details")
        self.assertFalse(result["eligibility"]["scan_authorized"])
        self.assertNotIn("competition", result["criterion_scores"])

    def test_competition_signal_requires_separate_source_metrics(self):
        profile = default_profile()
        candidate = {
            "criterion_signals": {
                "competition": {
                    "criterion": "competition",
                    "score": 90,
                    "source": "report count",
                    "collected_at": "2026-01-01T00:00:00Z",
                    "confidence": "high",
                    "competition_metrics": {"report_count": 200},
                    "derived_from_reports_only": True,
                }
            }
        }
        result = assess_candidate(candidate, profile)
        self.assertIn("competition", result["unknown_criteria"])

    def test_competition_signal_cannot_be_mislabeled_to_bypass_validation(self):
        profile = default_profile()
        candidate = {
            "criterion_signals": {
                "competition": {
                    "criterion": "rewards",
                    "score": 90,
                    "source": "report count",
                    "collected_at": "2026-01-01T00:00:00Z",
                    "confidence": "high",
                }
            }
        }
        result = assess_candidate(candidate, profile)
        self.assertIn("competition", result["unknown_criteria"])

    def test_explicit_competition_signal_is_scored_with_provenance(self):
        profile = default_profile()
        candidate = {
            "criterion_signals": {
                "competition": {
                    "criterion": "competition",
                    "score": 40,
                    "source": "platform researcher metrics",
                    "collected_at": "2026-12-16T00:00:00Z",
                    "confidence": "medium",
                    "competition_metrics": {"active_researchers": 12},
                }
            }
        }
        result = assess_candidate(candidate, profile)
        self.assertEqual(result["criterion_scores"]["competition"], 40)
        self.assertEqual(result["score_status"], "incomplete")
        self.assertEqual(result["score_interval"][0], 10.0)
        self.assertGreater(result["score_interval"][1], result["score_interval"][0])
        self.assertEqual(result["competition_confidence"], "medium")
        self.assertEqual(
            result["criterion_evidence"]["competition"]["source"],
            "platform researcher metrics",
        )

    def test_competition_signal_with_invalid_or_future_timestamp_is_unknown(self):
        profile = default_profile()
        for collected_at in ("not-a-date", "2099-01-01T00:00:00Z"):
            result = assess_candidate(
                {
                    "criterion_signals": {
                        "competition": {
                            "criterion": "competition",
                            "score": 40,
                            "source": "platform researcher metrics",
                            "collected_at": collected_at,
                            "confidence": "medium",
                            "competition_metrics": {"active_researchers": 12},
                        }
                    }
                },
                profile,
            )
            self.assertIn("competition", result["unknown_criteria"])

    def test_query_parser_marks_unknown_competition_instead_of_guessing(self):
        parsed = parse_opportunity_query(
            "أريد برامج سعودية قليلة المنافسة في REST API"
        )
        self.assertEqual(parsed["regions"], ["Saudi Arabia"])
        self.assertIn("rest_api", parsed["asset_types"])
        self.assertIn(
            "شرط المنافسة لا يمكن التحقق منه دون بيانات موثوقة من المصدر.",
            parsed["unresolved"],
        )
        self.assertIn(
            "نوع الأصل لا يُستخدم للتصفية إلا إذا أعاده المصدر صراحةً.",
            parsed["unresolved"],
        )

    def test_structured_preferences_do_not_become_false_program_name_filters(self):
        candidates = [
            {"name": "Program Alpha"},
            {"name": "Program Beta"},
        ]
        filtered, _interpretation = filter_candidate_summaries(
            candidates,
            "I want Saudi Arabia programs with low competition and REST API",
        )
        self.assertEqual(filtered, candidates)


class OpportunityRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temporary.name) / "opportunities.sqlite3")
        self.repository = OpportunityRepository(self.db)

    def tearDown(self):
        self.db.close()
        self.temporary.cleanup()

    def test_schema_migration_adds_versioned_profiles_and_assessments(self):
        self.assertEqual(SCHEMA_VERSION, 21)
        profile = self.repository.active_profile()
        self.assertEqual(profile["profile_id"], DEFAULT_PROFILE_ID)
        self.assertEqual(profile["version"], 1)

    def test_profile_updates_and_restore_create_new_immutable_versions(self):
        profile = default_profile()
        profile["weights"]["competition"] = 20
        profile["weights"]["scope_fit"] = 25
        updated = self.repository.save_profile(DEFAULT_PROFILE_ID, profile)
        self.assertEqual(updated["version"], 2)

        restored = self.repository.restore_profile(DEFAULT_PROFILE_ID, 1)
        self.assertEqual(restored["version"], 3)
        self.assertEqual(restored["config"]["weights"]["competition"], 25)
        self.assertEqual(
            [row["version"] for row in self.repository.profile_versions(DEFAULT_PROFILE_ID)],
            [1, 2, 3],
        )
        with (
            self.db.connect(write=True) as connection,
            self.assertRaises(sqlite3.IntegrityError),
        ):
            connection.execute(
                "UPDATE opportunity_profile_versions SET created_by='changed' "
                "WHERE profile_id=? AND version=1",
                (DEFAULT_PROFILE_ID,),
            )

    def test_profile_switch_does_not_create_a_new_version(self):
        profile = default_profile()
        profile["name"] = "Alternate profile"
        alternate = self.repository.save_profile("alternate-profile", profile)
        activated = self.repository.activate_profile(DEFAULT_PROFILE_ID)
        self.assertTrue(activated["is_active"])
        self.assertFalse(self.repository.profile("alternate-profile")["is_active"])
        self.assertEqual(
            len(self.repository.profile_versions("alternate-profile")),
            alternate["version"],
        )

    def test_candidate_upsert_deduplicates_and_marks_unseen_unavailable(self):
        summary = {
            "external_program_id": "22",
            "handle": "rails",
            "name": "Ruby on Rails",
            "program_url": "https://example.test/rails",
        }
        first = self.repository.save_candidate(
            "hackerone", summary, {"source": "api"}
        )
        second = self.repository.save_candidate(
            "hackerone", summary, {"source": "api"}
        )
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(self.repository.candidates()), 1)
        self.repository.mark_unseen_candidates_unavailable("hackerone", set())
        self.assertEqual(
            self.repository.candidates()[0]["access_status"],
            "unavailable",
        )


class OpportunityServiceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temporary.name) / "service.sqlite3")
        self.integration = _FakeIntegrationService(
            [
                {
                    "external_program_id": "22",
                    "handle": "rails",
                    "name": "Ruby on Rails",
                    "program_url": "https://example.test/rails",
                },
                {
                    "external_program_id": "23",
                    "handle": "shop",
                    "name": "Saudi Shop",
                    "program_url": "https://example.test/shop",
                },
            ]
        )
        self.service = OpportunityService(
            self.db,
            {"hackerone": self.integration},
        )

    def tearDown(self):
        self.db.close()
        self.temporary.cleanup()

    def test_discovery_is_read_only_deduplicated_and_keeps_scope_unknown(self):
        first = self.service.discover("hackerone")
        second = self.service.discover("hackerone")
        self.assertEqual(first["available_count"], 2)
        self.assertEqual(second["available_count"], 2)
        self.assertEqual(len(self.service.repository.candidates()), 2)
        self.assertEqual(
            self.integration.calls,
            2,
        )
        self.assertEqual(
            first["results"][0]["assessment"]["eligibility"]["status"],
            "needs_details",
        )
        self.assertFalse(
            first["results"][0]["assessment"]["eligibility"]["scan_authorized"]
        )

    def test_discovery_requires_a_successful_real_connection_test(self):
        self.integration.connection = {
            "status": "error",
            "last_test_at": "2026-12-16T00:00:00Z",
            "last_error_code": "authentication_failed",
            "last_error": "secret token must not escape",
        }
        with self.assertRaises(IntegrationOperationError) as raised:
            self.service.discover("hackerone")
        self.assertEqual(raised.exception.code, "authentication_failed")
        self.assertNotIn("secret", str(raised.exception))

    def test_import_fetches_only_the_selected_program_and_keeps_scope_categories(self):
        class FakeProgramRepository:
            def latest_program(self, integration_id, external_program_id):
                return {
                    "id": 8,
                    "integration_id": integration_id,
                    "external_program_id": external_program_id,
                    "name": "Selected program",
                    "content": {
                        "in_scope_assets": [{"asset_identifier": "api.example.test"}],
                        "scope_exclusions": [{"description": "legacy endpoint"}],
                        "unknown_scope_assets": [{"asset_identifier": "unknown"}],
                    },
                }

        self.integration.repository = FakeProgramRepository()
        result = self.service.import_selected("hackerone", "22")
        self.assertEqual(self.integration.selected_ids, ["22"])
        self.assertEqual(result["program"]["external_program_id"], "22")
        content = result["program"]["content"]
        self.assertIn("scope_exclusions", content)
        self.assertIn("unknown_scope_assets", content)
        self.assertNotIn("out_of_scope_assets", content)

    def test_overview_can_compare_a_profile_without_changing_the_active_profile(self):
        self.service.repository.active_profile()
        alternate = default_profile()
        alternate["name"] = "Alternate profile"
        self.service.repository.save_profile(
            "alternate-profile",
            alternate,
            activate=False,
        )
        overview = self.service.overview(profile_id="alternate-profile")
        self.assertEqual(overview["profile"]["profile_id"], "alternate-profile")
        self.assertEqual(
            self.service.repository.active_profile()["profile_id"],
            DEFAULT_PROFILE_ID,
        )


if __name__ == "__main__":
    unittest.main()
