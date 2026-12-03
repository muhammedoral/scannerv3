import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi import HTTPException

from app.domain_verification import issue_owner_key
from app.main import get_authorized_scan
from app.models import DomainAccess


class ScanAccessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.owner_key, owner_key_hash = issue_owner_key()
        self.scan = SimpleNamespace(id="scan-id", domain_id="domain-id")
        self.access = DomainAccess(domain_id="domain-id", owner_key_hash=owner_key_hash)

    def test_domain_owner_key_can_read_scan(self) -> None:
        session = Mock()
        session.get.side_effect = [self.scan, self.access]

        result = get_authorized_scan("scan-id", self.owner_key, session)

        self.assertIs(result, self.scan)

    def test_invalid_key_cannot_read_scan(self) -> None:
        session = Mock()
        session.get.side_effect = [self.scan, self.access]

        with self.assertRaises(HTTPException) as raised:
            get_authorized_scan("scan-id", "invalid-key", session)

        self.assertEqual(raised.exception.status_code, 403)

    def test_unknown_scan_returns_not_found(self) -> None:
        session = Mock()
        session.get.side_effect = [None]

        with self.assertRaises(HTTPException) as raised:
            get_authorized_scan("missing", self.owner_key, session)

        self.assertEqual(raised.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
