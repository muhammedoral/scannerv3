import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException, Response
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.domain_verification import owner_key_matches
from app.main import create_lab_challenge
from app.models import Domain, DomainAccess
from app.schemas import LabChallengeRequest
from app.target_policy import VULN_LAB_URL


class LabModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)
        self.request = SimpleNamespace(
            client=SimpleNamespace(host="127.0.0.1")
        )

    def tearDown(self) -> None:
        self.session.close()
        self.engine.dispose()

    def test_lab_challenge_is_disabled_by_default(self) -> None:
        with patch("app.main.settings.lab_mode_enabled", False):
            with self.assertRaises(HTTPException) as raised:
                create_lab_challenge(
                    LabChallengeRequest(),
                    self.request,
                    Response(),
                    self.session,
                )

        self.assertEqual(raised.exception.status_code, 404)
        self.assertIsNone(
            self.session.scalar(select(Domain).where(Domain.hostname == "juice-shop"))
        )

    def test_lab_challenge_issues_and_reuses_key_for_only_fixed_target(self) -> None:
        with (
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.enforce_rate_limits"),
        ):
            first = create_lab_challenge(
                LabChallengeRequest(),
                self.request,
                Response(),
                self.session,
            )
            second = create_lab_challenge(
                LabChallengeRequest(owner_key=first.owner_key),
                self.request,
                Response(),
                self.session,
            )

        domain = self.session.scalar(
            select(Domain).where(Domain.hostname == "juice-shop")
        )
        access = self.session.get(DomainAccess, domain.id)
        self.assertEqual(first.hostname, "juice-shop")
        self.assertTrue(first.verified)
        self.assertIsNone(first.dns_record_name)
        self.assertEqual(second.owner_key, first.owner_key)
        self.assertTrue(owner_key_matches(first.owner_key, access.owner_key_hash))
        self.assertIsNotNone(domain.verified_at)

    def test_lab_challenge_supports_allowlisted_vuln_lab(self) -> None:
        with (
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.settings.allowed_targets", f"http://juice-shop:3000,{VULN_LAB_URL}"),
            patch("app.main.enforce_rate_limits"),
        ):
            result = create_lab_challenge(
                LabChallengeRequest(target_url=VULN_LAB_URL),
                self.request,
                Response(),
                self.session,
            )

        self.assertEqual(result.hostname, "vuln-lab")
        self.assertTrue(result.verified)
        self.assertIsNotNone(
            self.session.scalar(select(Domain).where(Domain.hostname == "vuln-lab"))
        )

    def test_lab_challenge_rejects_unallowlisted_second_target(self) -> None:
        with (
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.settings.allowed_targets", "http://juice-shop:3000"),
        ):
            with self.assertRaises(HTTPException) as raised:
                create_lab_challenge(
                    LabChallengeRequest(target_url=VULN_LAB_URL),
                    self.request,
                    Response(),
                    self.session,
                )

        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
