from __future__ import annotations

import unittest
import json

from nubl.core.redaction import DEFAULT_REPLACEMENT, redact, redact_text


class RedactionTests(unittest.TestCase):
    def test_composite_headers_json_and_form_preserve_shape(self):
        source = (
            'POST /submit HTTP/1.1\n'
            'Authorization: Bearer auth-value-123\n'
            'Cookie: session=session-value; theme=dark-value\n'
            'Set-Cookie: refresh=refresh-value; Path=/; HttpOnly\n'
            'Content-Type: application/json\n\n'
            '{"username":"alice","password":"json-password",'
            '"access_token":"json-token","profile":{"ok":true}}\n'
            'api_key=form-key&note=keep-me&client_secret=form-secret'
        )

        result = redact(source)

        self.assertIn("Authorization: [REDACTED]", result)
        self.assertIn("Cookie: session=[REDACTED]; theme=[REDACTED]", result)
        self.assertIn("Set-Cookie: refresh=[REDACTED]; Path=[REDACTED]; HttpOnly", result)
        self.assertIn('"username":"alice"', result)
        self.assertIn('"password":"[REDACTED]"', result)
        self.assertIn('"access_token":"[REDACTED]"', result)
        self.assertIn('"profile":{"ok":true}', result)
        self.assertIn("api_key=[REDACTED]&note=keep-me&client_secret=[REDACTED]", result)

        for secret in (
            "auth-value-123", "session-value", "dark-value", "refresh-value",
            "json-password", "json-token", "form-key", "form-secret",
        ):
            self.assertNotIn(secret, result)

    def test_header_and_field_names_are_case_insensitive(self):
        source = (
            'aUtHoRiZaTiOn: Bearer mixed-auth\n'
            'cOoKiE: SID=mixed-cookie\n'
            'sEt-CoOkIe: SID=mixed-set-cookie\n'
            '{"PaSsWoRd":"mixed-password","API_KEY":"mixed-key",'
            '"SeCrEt":"mixed-secret"}\n'
            'ToKeN=mixed-form-token'
        )

        result = redact(source)

        self.assertNotIn("mixed-auth", result)
        self.assertNotIn("mixed-cookie", result)
        self.assertNotIn("mixed-set-cookie", result)
        self.assertNotIn("mixed-password", result)
        self.assertNotIn("mixed-key", result)
        self.assertNotIn("mixed-secret", result)
        self.assertNotIn("mixed-form-token", result)
        self.assertIn("aUtHoRiZaTiOn: [REDACTED]", result)
        self.assertIn('"PaSsWoRd":"[REDACTED]"', result)

    def test_plain_text_and_non_sensitive_fields_remain_inspectable(self):
        source = "status=ok&username=alice\nmessage: keep this text"
        self.assertEqual(redact(source), source)
        self.assertEqual(redact_text(source), source)

    def test_cookie_without_equals_and_mixed_nameless_parts_are_hidden_completely(self):
        source = "Cookie: SECRET\nCookie: good=visible; nameless; other=also-secret"
        result = redact(source)
        self.assertEqual(result, "Cookie: [REDACTED]\nCookie: [REDACTED]")
        self.assertNotIn("SECRET", result)
        self.assertNotIn("also-secret", result)

    def test_nested_json_objects_arrays_and_escaped_strings_are_redacted(self):
        source = (
            '{"outer":{"token":{"first":"one","second":"two"},'
            '"items":[{"api_key":["alpha-secret","beta-secret"]},{"secret":"s\\\"ecret"}],'
            '"note":"keep, commas and \\\"quotes\\\""}}'
        )
        result = redact(source)
        parsed = json.loads(result)
        self.assertEqual(parsed["outer"]["token"], "[REDACTED]")
        self.assertEqual(parsed["outer"]["items"][0]["api_key"], "[REDACTED]")
        self.assertEqual(parsed["outer"]["items"][1]["secret"], "[REDACTED]")
        self.assertEqual(parsed["outer"]["note"], 'keep, commas and "quotes"')
        for leaked in ("one", "two", "alpha-secret", "beta-secret", 's\\"ecret'):
            self.assertNotIn(leaked, result)

    def test_single_quoted_multiline_values_and_escaped_quotes_are_redacted(self):
        source = "{'password': 'SINGLE\nSECRET', 'note': 'keep, \\\'quotes\\\''}"
        result = redact(source)
        self.assertEqual(result, "{'password': '[REDACTED]', 'note': 'keep, \\\'quotes\\\''}")
        self.assertNotIn("SINGLE", result)
        self.assertNotIn("SECRET", result)

    def test_unterminated_single_quoted_value_fails_closed(self):
        source = "{'password': 'UNTERMINATED\nSECRET\nkeep=also-hidden"
        result = redact(source)
        self.assertNotIn("UNTERMINATED", result)
        self.assertNotIn("SECRET", result)
        self.assertNotIn("also-hidden", result)

    def test_empty_authorization_header_hides_unfolded_crlf_value_only(self):
        source = "Authorization:\r\nBearer CRLF-SECRET\r\nX: keep"
        result = redact(source)
        self.assertEqual(result, "Authorization:[REDACTED]\r\nX: keep")
        self.assertNotIn("CRLF-SECRET", result)

    def test_sensitive_field_redaction_stops_at_safe_boundaries(self):
        source = (
            "{'password': 'SECRET', 'username': 'keep'}\n"
            "token=TOKEN-SECRET&note=keep\r\n"
            "X: keep"
        )
        result = redact(source)
        self.assertIn("'username': 'keep'", result)
        self.assertIn("token=[REDACTED]&note=keep", result)
        self.assertIn("X: keep", result)
        self.assertNotIn("SECRET", result)
        self.assertNotIn("TOKEN-SECRET", result)

    def test_folded_sensitive_headers_are_hidden_including_continuations(self):
        source = (
            "Cookie: session=secret\n"
            "  continuation=still-secret\n"
            "X-Trace: keep-me\n"
            "Set-Cookie: sid=secret\r\n"
            "\tHttpOnly=also-secret"
        )
        result = redact(source)
        self.assertIn("Cookie: [REDACTED]", result)
        self.assertIn("Set-Cookie: [REDACTED]", result)
        self.assertIn("X-Trace: keep-me", result)
        for leaked in ("secret", "still-secret", "also-secret"):
            self.assertNotIn(leaked, result)

    def test_valid_json_remains_valid_after_redaction(self):
        source = '{"token":{"nested":[1,{"password":"x"}]},"ok":true}'
        result = redact(source)
        parsed = json.loads(result)
        self.assertEqual(parsed["token"], "[REDACTED]")
        self.assertTrue(parsed["ok"])

    def test_truncated_json_field_whitespace_variants_do_not_leak(self):
        source = (
            '{"password"\n: "LEAK-A"\n'
            '{"password":\n"LEAK-B"\n'
            '{"password"\r\n:\r\n"LEAK-C"\r\n'
            '{"password":\nLEAK-D'
        )
        result = redact(source)
        for leaked in ("LEAK-A", "LEAK-B", "LEAK-C", "LEAK-D"):
            self.assertNotIn(leaked, result)
        self.assertEqual(result.count('"[REDACTED]"'), 4)
        self.assertEqual(result.count("[REDACTED]"), 4)

    def test_truncated_json_composite_fails_closed_without_sensitive_tail(self):
        source = '{"password": {"nested":"COMPOSITE-LEAK", "other": [1, 2]}'
        result = redact(source)
        self.assertNotIn("COMPOSITE-LEAK", result)
        self.assertEqual(result, '{"password": "[REDACTED]"')

    def test_whitespace_json_redaction_preserves_valid_json_shape(self):
        source = '{\n  "password"\r\n  :\r\n  "valid-secret",\n  "ok": true\n}'
        result = redact(source)
        parsed = json.loads(result)
        self.assertEqual(parsed, {"password": "[REDACTED]", "ok": True})

    def test_custom_replacement_is_used_without_exposing_values(self):
        result = redact('Authorization: secret-value', replacement="<hidden>")
        self.assertEqual(result, "Authorization: <hidden>")
        self.assertNotIn("secret-value", result)

    def test_invalid_inputs_raise(self):
        with self.assertRaises(TypeError):
            redact(None)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            redact("token=value", replacement=None)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            redact("token=value", replacement="")
        with self.assertRaises(ValueError):
            redact("token=value", replacement="bad\nmarker")

    def test_limitations_are_explicit_and_unrecognised_shapes_are_not_claimed_safe(self):
        custom_name = "vault-value"
        arbitrary_prose = f"custom_credential: {custom_name}"
        result = redact(arbitrary_prose)
        self.assertEqual(result, arbitrary_prose)
        self.assertIn(custom_name, result)
        self.assertEqual(DEFAULT_REPLACEMENT, "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
