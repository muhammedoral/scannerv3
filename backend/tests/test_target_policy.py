import unittest
from unittest.mock import patch

from app.target_policy import (
    LAB_TARGET_URL,
    VULN_LAB_URL,
    TargetPolicyError,
    allowed_target_urls,
    resolve_scan_target,
    validate_allowed_target_url,
)


class TargetPolicyTests(unittest.TestCase):
    def test_default_allowlist_contains_only_juice_shop(self) -> None:
        with patch(
            "app.target_policy.settings.allowed_targets",
            "http://juice-shop:3000",
        ):
            self.assertEqual(allowed_target_urls(), frozenset({LAB_TARGET_URL}))

    def test_allowed_target_resolves_without_ip_or_dns_lookup(self) -> None:
        with patch(
            "app.target_policy.settings.allowed_targets",
            "http://juice-shop:3000",
        ):
            self.assertEqual(
                resolve_scan_target("juice-shop", lab_mode_enabled=True),
                (LAB_TARGET_URL, []),
            )

    def test_vuln_lab_is_allowed_only_when_explicitly_configured(self) -> None:
        with patch(
            "app.target_policy.settings.allowed_targets",
            f"{LAB_TARGET_URL},{VULN_LAB_URL}",
        ):
            self.assertEqual(
                resolve_scan_target("vuln-lab", lab_mode_enabled=True),
                (VULN_LAB_URL, []),
            )
        with patch(
            "app.target_policy.settings.allowed_targets",
            LAB_TARGET_URL,
        ), self.assertRaises(TargetPolicyError):
            resolve_scan_target("vuln-lab", lab_mode_enabled=True)

    def test_external_domains_and_ip_targets_are_rejected(self) -> None:
        with patch(
            "app.target_policy.settings.allowed_targets",
            "http://juice-shop:3000",
        ):
            for hostname in (
                "example.com",
                "juice-shop.example.com",
                "127.0.0.1",
                "localhost",
                "juice-shop:3000",
                "http://juice-shop:3000",
            ):
                with self.subTest(hostname=hostname), self.assertRaises(TargetPolicyError):
                    resolve_scan_target(hostname, lab_mode_enabled=True)

    def test_allowlist_rejects_non_local_or_ambiguous_urls(self) -> None:
        for configured in (
            "https://example.com:443",
            "http://127.0.0.1:3000",
            "http://localhost:3000",
            "http://juice-shop.example:3000",
            "http://user:pass@juice-shop:3000",
            "http://juice-shop:3000/private",
            "http://juice-shop:3000?target=example.com",
            "",
        ):
            with self.subTest(configured=configured), patch(
                "app.target_policy.settings.allowed_targets",
                configured,
            ), self.assertRaises(TargetPolicyError):
                allowed_target_urls()

    def test_worker_target_must_match_exact_allowlist_entry(self) -> None:
        with patch(
            "app.target_policy.settings.allowed_targets",
            "http://juice-shop:3000",
        ):
            self.assertEqual(validate_allowed_target_url(LAB_TARGET_URL), LAB_TARGET_URL)
            for target_url in (
                "http://juice-shop:3001",
                "http://juice-shop:3000/path",
                "https://juice-shop:3000",
                "http://other-service:3000",
            ):
                with self.subTest(target_url=target_url), self.assertRaises(TargetPolicyError):
                    validate_allowed_target_url(target_url)

    def test_lab_target_requires_lab_mode(self) -> None:
        with patch(
            "app.target_policy.settings.allowed_targets",
            "http://juice-shop:3000",
        ), self.assertRaises(TargetPolicyError):
            resolve_scan_target("juice-shop", lab_mode_enabled=False)


if __name__ == "__main__":
    unittest.main()
