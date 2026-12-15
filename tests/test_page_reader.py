import socket
import unittest
from unittest.mock import patch

from page_reader import _connect_to_pinned_public_ip, validate_public_url


class PublicPageValidationTests(unittest.TestCase):
    def test_only_http_and_https_public_addresses_are_accepted(self):
        self.assertEqual(validate_public_url("https://8.8.8.8/policy"), "https://8.8.8.8/policy")
        for url in (
            "file:///C:/Windows/win.ini",
            "http://127.0.0.1/",
            "http://localhost/",
            "https://8.8.8.8:444/",
            "https://user:password@example.com/",
            "https://example.com/policy?api_key=secret",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_public_url(url)

    @patch(
        "page_reader.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
        ],
    )
    def test_dns_name_is_accepted_only_when_all_addresses_are_public(self, _resolve):
        self.assertEqual(validate_public_url("https://policy.example.org/path"),
                         "https://policy.example.org/path")

    @patch(
        "page_reader.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443)),
        ],
    )
    def test_mixed_public_and_private_dns_results_are_rejected(self, _resolve):
        with self.assertRaises(ValueError):
            validate_public_url("https://mixed.example.org/")

    @patch("page_reader.socket.socket")
    @patch(
        "page_reader.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
        ],
    )
    def test_connection_uses_the_validated_numeric_address(self, _resolve, socket_factory):
        connection = socket_factory.return_value
        self.assertIs(
            _connect_to_pinned_public_ip("policy.example.org", 443),
            connection,
        )
        connection.connect.assert_called_once_with(("1.1.1.1", 443))


if __name__ == "__main__":
    unittest.main()
