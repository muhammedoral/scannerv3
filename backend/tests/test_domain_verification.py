import unittest

from app.domain_verification import issue_owner_key, owner_key_matches


class DomainVerificationTests(unittest.TestCase):
    def test_owner_key_is_required_and_only_its_hash_is_stored(self) -> None:
        owner_key, owner_key_hash = issue_owner_key()

        self.assertTrue(owner_key_matches(owner_key, owner_key_hash))
        self.assertFalse(owner_key_matches("wrong-key", owner_key_hash))
        self.assertFalse(owner_key_matches(None, owner_key_hash))
        self.assertNotEqual(owner_key, owner_key_hash)


if __name__ == "__main__":
    unittest.main()
