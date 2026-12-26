import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
import urllib.error
from unittest import mock

import nan_usage

TEST_KEY = b"0123456789abcdef"
HOST = ".nan.builders"


def encrypt_v10(key: bytes, host: str, value: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding

    raw = hashlib.sha256(host.encode()).digest() + value.encode()
    padder = padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).encryptor()
    return b"v10" + enc.update(padded) + enc.finalize()


def make_cookie_db(path: str, rows: list[tuple[str, str, str]]) -> None:
    """rows: (host_key, name, value) or encrypted pairs inserted with empty value."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(
        """CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, top_frame_site_key TEXT,
           name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER,
           is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER,
           is_persistent INTEGER, priority INTEGER, samesite INTEGER, source_scheme INTEGER,
           source_port INTEGER, last_update_utc INTEGER, source_type INTEGER,
           has_cross_site_ancestor INTEGER)"""
    )
    for host, name, value in rows:
        con.execute(
            "INSERT INTO cookies (host_key, name, value, encrypted_value, path, "
            "last_access_utc) VALUES (?, ?, ?, ?, '/', 1)",
            (host, name, value, encrypt_v10(TEST_KEY, host, value) if value else b""),
        )
    con.commit()
    con.close()


class DecryptTest(unittest.TestCase):
    def test_decrypt_v10_strips_domain_hash(self):
        token = "jwt-like-value"
        enc = encrypt_v10(TEST_KEY, HOST, token)
        self.assertEqual(nan_usage.decrypt_v10(enc, HOST, TEST_KEY), token)

    def test_plain_value_is_returned_as_is(self):
        self.assertEqual(
            nan_usage.read_cookie_value(b"", "plain", HOST, TEST_KEY), "plain"
        )


class CookieLookupTest(unittest.TestCase):
    def test_picks_nan_session_from_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_cookie_db(
                os.path.join(tmp, "Default", "Cookies"),
                [("other.example", "nan_session", "nope"), (HOST, "nan_session", "tok")],
            )
            found = nan_usage.find_session_cookie(tmp, key=TEST_KEY)
            self.assertEqual(found, "tok")

    def test_missing_profile_raises_lookup_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(LookupError):
                nan_usage.find_session_cookie(tmp, key=TEST_KEY)


class SummaryTest(unittest.TestCase):
    def test_summary_reports_balance_model_usage_and_cache(self):
        data = {
            "enabled": True,
            "tier": "packs",
            "packCredits": 80.4,
            "packExpiresAt": "2027-06-08T17:46:15Z",
            "cacheSavedCredits": 970.22924,
            "cacheSavedSince": "2026-12-08T18:00:00Z",
            "models": [
                {
                    "model": "deepseek-v4-flash",
                    "displayName": "DeepSeek V4-Flash (4.1-1214 version)",
                    "creditsThisMonth": 111.6,
                    "tokensThisMonth": 99759454,
                }
            ],
        }
        out = nan_usage.format_summary(data)
        self.assertIn("80.4 credits left", out)
        self.assertIn("expires 2027-06-08", out)
        self.assertIn("DeepSeek V4-Flash (4.1-1214 version)", out)
        self.assertIn("111.6 credits", out)
        self.assertIn("99.8M tokens", out)
        self.assertIn("970.2 credits", out)
        self.assertIn("since 2026-12-08", out)


class FetchTest(unittest.TestCase):
    def test_401_raises_clear_error(self):
        def opener(req):
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)

        with self.assertRaises(nan_usage.SessionError) as ctx:
            nan_usage.fetch_credits("expired", opener=opener)
        self.assertIn("401", str(ctx.exception))

    def test_success_returns_json(self):
        class Resp:
            def __init__(self, body):
                self.body = body

            def read(self):
                return self.body

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(req):
            self.assertEqual(req.get_header("Cookie"), "nan_session=good")
            return Resp(json.dumps({"enabled": True}).encode())

        self.assertEqual(nan_usage.fetch_credits("good", opener=opener), {"enabled": True})
