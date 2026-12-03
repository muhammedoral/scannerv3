import unittest
from unittest.mock import patch

from fastapi import HTTPException
from redis.exceptions import RedisError

from app.rate_limits import enforce_rate_limits


class RateLimitTests(unittest.TestCase):
    @patch("app.rate_limits.redis_client")
    def test_limit_returns_retry_after(self, redis_client) -> None:
        redis_client.eval.return_value = [1, 42]

        with self.assertRaises(HTTPException) as raised:
            enforce_rate_limits((("scan", "owner-key", 2, 60),))

        self.assertEqual(raised.exception.status_code, 429)
        self.assertEqual(raised.exception.headers["Retry-After"], "42")

    @patch("app.rate_limits.redis_client")
    def test_multiple_limits_are_checked_in_one_atomic_script(self, redis_client) -> None:
        redis_client.eval.return_value = [0, 0]

        enforce_rate_limits(
            (
                ("scan-ip", "192.0.2.10", 1, 86400),
                ("scan-domain", "domain-id", 1, 86400),
            )
        )

        call = redis_client.eval.call_args.args
        self.assertEqual(call[1], 2)
        self.assertEqual(len(call[2:4]), 2)
        self.assertEqual(call[4:], ("1", "86400", "1", "86400"))

    @patch("app.rate_limits.redis_client")
    def test_denied_rule_returns_its_remaining_window(self, redis_client) -> None:
        redis_client.eval.return_value = [2, 3600]

        with self.assertRaises(HTTPException) as raised:
            enforce_rate_limits(
                (
                    ("scan-ip", "192.0.2.10", 1, 86400),
                    ("scan-domain", "domain-id", 1, 86400),
                )
            )

        self.assertEqual(raised.exception.status_code, 429)
        self.assertEqual(raised.exception.headers["Retry-After"], "3600")

    @patch("app.rate_limits.redis_client")
    def test_redis_failure_fails_closed(self, redis_client) -> None:
        redis_client.eval.side_effect = RedisError("redis unavailable")

        with self.assertRaises(HTTPException) as raised:
            enforce_rate_limits((("scan", "owner-key", 2, 60),))

        self.assertEqual(raised.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
