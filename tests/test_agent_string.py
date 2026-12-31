"""The requests go out from every user's machine, so their agent string names the program and nobody."""
import io
import unittest
from unittest import mock

import resolve


class AgentString(unittest.TestCase):
    def test_every_request_names_only_the_program(self):
        sent = []

        def answer(req, timeout):
            sent.append((req.full_url, req.get_header("User-agent")))
            return io.BytesIO(b"{}")

        with mock.patch("urllib.request.urlopen", answer):
            resolve.jsonld_org("example.org")
            resolve._get_json("https://rdap.example/domain/example.org")
        self.assertEqual(sent, [
            ("https://example.org/robots.txt", "netwitness/1"),
            ("https://example.org/", "netwitness/1"),
            ("https://rdap.example/domain/example.org", "netwitness/1"),
        ])


if __name__ == "__main__":
    unittest.main()
