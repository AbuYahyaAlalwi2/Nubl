from __future__ import annotations

import socket
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from nubl.core.capability_source import (
    MAX_PERCENT_DECODE_DEPTH,
    MAX_SOURCE_URL_LENGTH,
    validate_policy_source_url,
)


class CapabilitySourceTests(unittest.TestCase):
    def assertRejected(self, value: object) -> None:
        with self.assertRaises(ValueError):
            validate_policy_source_url(value)

    def test_accepts_lowercase_http_https_ascii_hosts_and_exact_default_ports(self):
        for value in (
            "https://example.test/policy", "http://example.test:80/rules",
            "https://example.test:443/rules", "https://sub-domain.example.test/a%2Fb",
            "  https://example.test/policy  ",
        ):
            with self.subTest(value=value):
                self.assertEqual(validate_policy_source_url(value), value.strip())

    def test_rejects_uppercase_scheme_before_urlsplit_can_normalize_it(self):
        for value in ("HTTP://example.test/policy", "Https://example.test/policy", "hTtPs://example.test/policy"):
            with self.subTest(value=value): self.assertRejected(value)

    def test_rejects_query_and_fragment_delimiters_even_when_empty(self):
        for value in ("https://example.test/policy?", "https://example.test/policy#", "https://example.test/policy?x=1", "https://example.test/policy#section"):
            with self.subTest(value=value): self.assertRejected(value)

    def test_port_policy_is_canonical_and_conservative(self):
        for value in ("https://example.test:", "https://example.test:0/policy", "https://example.test:00/policy", "https://example.test:080/policy", "https://example.test:0443/policy", "https://example.test:80/policy", "http://example.test:443/policy", "https://example.test:8443/policy"):
            with self.subTest(value=value): self.assertRejected(value)
        self.assertEqual(validate_policy_source_url("http://example.test:80/policy"), "http://example.test:80/policy")
        self.assertEqual(validate_policy_source_url("https://example.test:443/policy"), "https://example.test:443/policy")

    def test_rejects_case_insensitive_percent_encoded_query_and_fragment_delimiters(self):
        for value in ("https://example.test/policy%3Ftoken", "https://example.test/policy%3ftoken", "https://example.test/policy%23section", "https://example.test/policy%23SECTION"):
            with self.subTest(value=value): self.assertRejected(value)

    def test_rejects_nested_percent_encoding_that_regenerates_delimiters(self):
        for value in ("https://example.test/policy%253Ftoken", "https://example.test/policy%2523section", "https://example.test/policy%25253fsecret", "https://example.test/policy%252523secret"):
            with self.subTest(value=value): self.assertRejected(value)

    def test_allows_non_delimiter_path_encoding_without_network_access(self):
        self.assertEqual(validate_policy_source_url("https://example.test/a%2Fb%252Fc"), "https://example.test/a%2Fb%252Fc")

    def test_ascii_host_is_supported_but_unicode_idna_is_not_enabled(self):
        self.assertEqual(validate_policy_source_url("https://xn--bcher-kva.example/policy"), "https://xn--bcher-kva.example/policy")
        for value in ("https://bücher.example/policy", "https://例え.テスト/policy"):
            with self.subTest(value=value): self.assertRejected(value)

    def test_rejects_credentials_malformed_hosts_and_unsafe_characters(self):
        for value in ("https://user:pass@example.test/policy", "https:///policy", "https://127.0.0.1/policy", "https://example.test\\evil/policy", "https://example.test/policy with-space", "https://example.test/policy\nX-Header: leaked", "https://example.test/%ZZ", "https://example.test/%0a", "https://example.test/%5c", "https://example.test/%20", "ftp://example.test/policy", "file://example.test/policy", "not a URL", None, 42):
            with self.subTest(value=value): self.assertRejected(value)

    def test_never_performs_dns_or_network_access(self):
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS call")) as getaddrinfo, patch.object(socket, "gethostbyname", side_effect=AssertionError("DNS call")) as gethostbyname, patch.object(socket, "create_connection", side_effect=AssertionError("network call")) as connect:
            self.assertEqual(validate_policy_source_url("https://offline.invalid/policy"), "https://offline.invalid/policy")
        getaddrinfo.assert_not_called(); gethostbyname.assert_not_called(); connect.assert_not_called()


class DifferentialContractTests(unittest.TestCase):
    """Document intentional new-input differences; do not alter legacy readers."""
    @staticmethod
    def legacy_authorization_shape_accepts(value: str) -> bool:
        parsed = urlsplit(value)
        return bool(parsed.scheme.lower() in {"http", "https"} and parsed.hostname and parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment)

    def test_legacy_reader_accepts_cases_new_policy_rejects(self):
        for value in ("HTTPS://example.test/policy", "https://example.test/policy?", "https://example.test/policy#", "https://example.test:8443/policy", "https://example.test:080/policy"):
            with self.subTest(value=value):
                self.assertTrue(self.legacy_authorization_shape_accepts(value))
                with self.assertRaises(ValueError): validate_policy_source_url(value)

    def test_legacy_host_contract_remains_external_and_ascii(self):
        self.assertEqual(validate_policy_source_url("https://example.test/policy"), "https://example.test/policy")


class CapabilitySourceBoundaryTests(unittest.TestCase):
    def assertRejected(self, value: object) -> None:
        with self.assertRaises(ValueError): validate_policy_source_url(value)

    def test_rejects_unsafe_values_revealed_after_a_decode(self):
        for suffix in ("%25ZZ", "%250a", "%255c", "%2520"):
            with self.subTest(suffix=suffix): self.assertRejected("https://example.test/policy" + suffix)

    def test_percent_decode_depth_is_fixed_and_fails_closed(self):
        nested = "%25" * (MAX_PERCENT_DECODE_DEPTH + 2) + "2F"
        self.assertRejected("https://example.test/policy" + nested)

    def test_url_length_limit_is_explicit(self):
        self.assertRejected("https://example.test/" + "a" * MAX_SOURCE_URL_LENGTH)
        accepted = "https://example.test/" + "a" * (MAX_SOURCE_URL_LENGTH - len("https://example.test/"))
        self.assertEqual(validate_policy_source_url(accepted), accepted)


if __name__ == "__main__":
    unittest.main()

def test_legacy_nonconforming_row_can_be_read_and_approved_without_rewrite(tmp_path):
    from nubl.core.database import Database
    db=Database(tmp_path/'legacy.sqlite3')
    try:
        program=db.add_program('legacy')
        legacy='HTTPS://legacy.example/policy?'
        db._conn.execute("INSERT INTO capabilities (id,program_id,allowed_hosts_json,excluded_hosts_json,allowed_actions_json,category,starts_at,expires_at,max_rps,max_concurrency,source_url,approved,status,created_at,approved_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ('legacy-cap',program,'["*.legacy.example"]','[]','["http_get"]','active-safe','2026-01-01T00:00:00+00:00','2027-01-01T00:00:00+00:00',1.0,1,legacy,0,'active','2026-01-01T00:00:00+00:00',None))
        db._conn.commit()
        assert db.list_capabilities()[0]['source_url'] == legacy
        assert db.approve_capability('legacy-cap') is True
        row=db._conn.execute('SELECT source_url, approved FROM capabilities WHERE id=?',('legacy-cap',)).fetchone()
        assert row['source_url'] == legacy and row['approved'] == 1
    finally: db.close()
