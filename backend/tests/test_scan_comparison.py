import unittest
from datetime import datetime, timezone

from fastapi import HTTPException, Response
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.domain_verification import issue_owner_key
from app.main import compare_scans, get_scan_history
from app.models import Domain, DomainAccess, Scan, ScanReport


class ScanComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)
        self.owner_key, key_hash = issue_owner_key()
        self.domain = Domain(
            id="compare-domain",
            hostname="juice-shop",
            verified_at=datetime.now(timezone.utc),
        )
        self.session.add(self.domain)
        self.session.add(DomainAccess(domain_id=self.domain.id, owner_key_hash=key_hash))
        self.session.add_all(
            [
                Scan(
                    id="base-scan",
                    domain_id=self.domain.id,
                    target_url="http://juice-shop:3000",
                    status="completed",
                    progress=100,
                    message="complete",
                ),
                Scan(
                    id="current-scan",
                    domain_id=self.domain.id,
                    target_url="http://juice-shop:3000",
                    status="completed",
                    progress=100,
                    message="complete",
                ),
            ]
        )
        self.session.add_all(
            [
                ScanReport(
                    scan_id="base-scan",
                    results={
                        "security_score": 60,
                        "findings": [
                            {"title": "Resolved", "location": "/old", "owasp_category": "A05"},
                            {"title": "Persistent", "location": "/same", "owasp_category": "A05"},
                        ],
                    },
                ),
                ScanReport(
                    scan_id="current-scan",
                    results={
                        "security_score": 75,
                        "findings": [
                            {"title": "Persistent", "location": "/same", "owasp_category": "A05"},
                            {"title": "New", "location": "/new", "owasp_category": "A03"},
                        ],
                    },
                ),
            ]
        )
        self.session.commit()

    def tearDown(self) -> None:
        self.session.close()
        self.engine.dispose()

    def test_comparison_returns_score_delta_and_finding_sets(self) -> None:
        comparison = compare_scans(
            "base-scan",
            "current-scan",
            Response(),
            self.owner_key,
            self.session,
        )

        self.assertEqual(comparison["score_delta"], 15)
        self.assertEqual(comparison["resolved_findings"][0]["title"], "Resolved")
        self.assertEqual(comparison["new_findings"][0]["title"], "New")
        self.assertEqual(comparison["persistent_findings"][0]["title"], "Persistent")

    def test_history_is_limited_to_the_domain_owner(self) -> None:
        entries = get_scan_history(
            self.domain.id,
            Response(),
            self.owner_key,
            self.session,
        )
        self.assertEqual(len(entries), 2)

        with self.assertRaises(HTTPException) as raised:
            get_scan_history(
                self.domain.id,
                Response(),
                "invalid",
                self.session,
            )
        self.assertEqual(raised.exception.status_code, 403)

    def test_comparison_rejects_scans_from_different_domains(self) -> None:
        other_domain = Domain(
            id="other-domain",
            hostname="vuln-lab",
            verified_at=datetime.now(timezone.utc),
        )
        self.session.add(other_domain)
        self.session.add(
            DomainAccess(domain_id=other_domain.id, owner_key_hash=self.session.get(
                DomainAccess, self.domain.id
            ).owner_key_hash)
        )
        self.session.add(
            Scan(
                id="other-scan",
                domain_id=other_domain.id,
                target_url="http://vuln-lab:8081",
                status="completed",
                progress=100,
                message="complete",
            )
        )
        self.session.add(ScanReport(scan_id="other-scan", results={"security_score": 80, "findings": []}))
        self.session.commit()

        with self.assertRaises(HTTPException) as raised:
            compare_scans(
                "base-scan",
                "other-scan",
                Response(),
                self.owner_key,
                self.session,
            )
        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
