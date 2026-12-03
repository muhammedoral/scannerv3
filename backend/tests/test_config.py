import unittest

from pydantic import ValidationError

from app.config import Settings


class SettingsTests(unittest.TestCase):
    def test_scan_cooldown_defaults_to_one_day_and_is_configurable(self) -> None:
        self.assertEqual(Settings().scan_cooldown_seconds, 86_400)
        self.assertEqual(Settings(scan_cooldown_seconds=15).scan_cooldown_seconds, 15)

    def test_scan_cooldown_rejects_non_positive_values(self) -> None:
        with self.assertRaises(ValidationError):
            Settings(scan_cooldown_seconds=0)

    def test_postgres_urls_are_normalized_to_psycopg3(self) -> None:
        self.assertEqual(
            Settings(database_url="postgres://scanner:secret@db/scanner").database_url,
            "postgresql+psycopg://scanner:secret@db/scanner",
        )
        self.assertEqual(
            Settings(database_url="postgresql://scanner:secret@db/scanner").database_url,
            "postgresql+psycopg://scanner:secret@db/scanner",
        )

    def test_llm_provider_is_restricted_to_supported_providers(self) -> None:
        for provider in ("gemini", "openai"):
            self.assertEqual(Settings(llm_provider=provider).llm_provider, provider)
        with self.assertRaises(ValidationError):
            Settings(llm_provider="other")


if __name__ == "__main__":
    unittest.main()
