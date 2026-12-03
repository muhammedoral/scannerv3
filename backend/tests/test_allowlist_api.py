import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import HTTPException, Response
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.domain_verification import issue_owner_key
from app.main import create_domain_challenge, create_scan, get_allowed_targets
from app.models import Domain, DomainAccess
from app.schemas import DomainChallengeRequest, ScanCreateRequest
from app.target_policy import LAB_TARGET_URL, VULN_LAB_URL


class AllowlistApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)
        self.request = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))

    def tearDown(self) -> None:
        self.session.close()
        self.engine.dispose()

    def test_target_list_exposes_only_configured_lab_services(self) -> None:
        response = Response()
        with (
            patch(
                "app.main.settings.allowed_targets",
                f"{LAB_TARGET_URL},{VULN_LAB_URL}",
            ),
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.settings.scan_cooldown_seconds", 15),
        ):
            payload = get_allowed_targets(response)

        self.assertEqual(payload["targets"], [LAB_TARGET_URL, VULN_LAB_URL])
        self.assertEqual(payload["scan_cooldown_seconds"], 15)

    def test_external_domain_is_rejected_before_rate_limit_or_database_access(self) -> None:
        db = Mock()
        with (
            patch("app.main.settings.allowed_targets", "http://juice-shop:3000"),
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.enforce_rate_limits") as enforce_limits,
        ):
            with self.assertRaises(HTTPException) as raised:
                create_domain_challenge(
                    DomainChallengeRequest(hostname="example.com"),
                    self.request,
                    Response(),
                    db,
                )

        self.assertEqual(raised.exception.status_code, 403)
        enforce_limits.assert_not_called()
        self.assertEqual(db.mock_calls, [])

    def test_allowlisted_docker_service_is_verified_without_dns_challenge(self) -> None:
        with (
            patch("app.main.settings.allowed_targets", "http://juice-shop:3000"),
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.enforce_rate_limits"),
        ):
            result = create_domain_challenge(
                DomainChallengeRequest(hostname="juice-shop"),
                self.request,
                Response(),
                self.session,
            )

        self.assertTrue(result.verified)
        self.assertEqual(result.hostname, "juice-shop")
        self.assertIsNone(result.dns_record_name)
        self.assertIsNone(result.dns_record_value)
        self.assertTrue(result.owner_key)

    def test_allowed_target_is_queued_for_the_celery_worker(self) -> None:
        owner_key, owner_key_hash = issue_owner_key()
        domain = Domain(
            id="juice-shop-domain",
            hostname="juice-shop",
            verified_at=datetime.now(timezone.utc),
        )
        self.session.add(domain)
        self.session.add(
            DomainAccess(domain_id=domain.id, owner_key_hash=owner_key_hash)
        )
        self.session.commit()

        with (
            patch("app.main.settings.allowed_targets", "http://juice-shop:3000"),
            patch("app.main.settings.lab_mode_enabled", True),
            patch("app.main.settings.scan_cooldown_seconds", 15),
            patch("app.main.enforce_rate_limits") as enforce_limits,
            patch("app.main.prepare_scan.delay") as enqueue,
        ):
            scan = create_scan(
                ScanCreateRequest(
                    domain_id=domain.id,
                    authorization_confirmed=True,
                ),
                self.request,
                Response(),
                owner_key,
                self.session,
            )

        self.assertEqual(scan.target_url, "http://juice-shop:3000")
        self.assertEqual(scan.status, "queued")
        enqueue.assert_called_once_with(scan.id)
        self.assertEqual(
            [rule[3] for rule in enforce_limits.call_args.args[0]],
            [15, 15],
        )


if __name__ == "__main__":
    unittest.main()
