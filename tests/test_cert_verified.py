"""A certificate nobody vouches for is no evidence: anyone can sign one that names a well-known organisation."""
import ssl
import unittest
from unittest import mock

import resolve


class CertVerified(unittest.TestCase):
    def test_the_handshake_verifies_and_a_failure_is_absence(self):
        asked = []

        def refuse(ctx, sock, **kw):
            asked.append((ctx.verify_mode, ctx.check_hostname, kw["server_hostname"]))
            raise ssl.SSLCertVerificationError("self-signed certificate")

        with mock.patch("socket.create_connection"), mock.patch.object(ssl.SSLContext, "wrap_socket", refuse):
            self.assertIsNone(resolve.cert_org("example.org"))
        self.assertEqual(asked, [(ssl.CERT_REQUIRED, True, "example.org")])


if __name__ == "__main__":
    unittest.main()
