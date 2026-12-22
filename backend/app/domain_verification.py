import hashlib
import hmac
import secrets


def hash_owner_key(owner_key: str) -> str:
    return hashlib.sha256(owner_key.encode("utf-8")).hexdigest()


def issue_owner_key() -> tuple[str, str]:
    owner_key = secrets.token_urlsafe(32)
    return owner_key, hash_owner_key(owner_key)


def owner_key_matches(owner_key: str | None, expected_hash: str | None) -> bool:
    if not owner_key or not expected_hash:
        return False
    return hmac.compare_digest(hash_owner_key(owner_key), expected_hash)