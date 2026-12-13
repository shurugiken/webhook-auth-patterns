import hashlib
import hmac
import unittest

from examples.hmac_verify import verify_hmac_webhook


class HmacVerificationTests(unittest.TestCase):
    def test_malformed_signature(self):
        for signature in (None, 123, b"0" * 64, "", "0" * 63, "0" * 65,
                          "0" * 63 + "g", "0" * 63 + "\u00e9", "0" * 64 + "\n"):
            with self.subTest(signature=signature):
                self.assertEqual(
                    verify_hmac_webhook("{}", signature, 123, "test-secret", now_sec=123),
                    (False, "malformed signature"),
                )

    def test_uppercase_signature(self):
        secret = "test-secret"
        body = '{"name":"caf\u00e9"}'
        signature = hmac.new(
            secret.encode(), f"123.{body}".encode(), hashlib.sha256
        ).hexdigest().upper()
        self.assertEqual(
            verify_hmac_webhook(body, signature, 123, secret, now_sec=123),
            (True, None),
        )
