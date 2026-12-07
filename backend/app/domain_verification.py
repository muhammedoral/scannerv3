import hashlib
import hmac
import secrets
import subprocess

DNS_RECORD_PREFIX = "_bersez-verify"


def hash_owner_key(owner_key: str) -> str:
    return hashlib.sha256(owner_key.encode("utf-8")).hexdigest()


def issue_owner_key() -> tuple[str, str]:
    owner_key = secrets.token_urlsafe(32)
    return owner_key, hash_owner_key(owner_key)


def issue_dns_challenge(hostname: str) -> tuple[str, str, str]:
    token = f"bersez-site-verification={secrets.token_urlsafe(24)}"
    record_name = f"{DNS_RECORD_PREFIX}.{hostname.strip().lower().rstrip('.')}"
    return record_name, token, hash_owner_key(token)


def owner_key_matches(owner_key: str | None, expected_hash: str | None) -> bool:
    if not owner_key or not expected_hash:
        return False
    return hmac.compare_digest(hash_owner_key(owner_key), expected_hash)


def check_dns_txt_ownership(hostname: str, expected_token_hash: str | None) -> bool:
    if not expected_token_hash:
        return False

    record_fqdn = f"{DNS_RECORD_PREFIX}.{hostname.strip().lower().rstrip('.')}"
    txt_values: list[str] = []

    try:
        import dns.resolver  # type: ignore[import-not-found]

        answers = dns.resolver.resolve(record_fqdn, "TXT", lifetime=6.0)
        for rdata in answers:
            joined = "".join(
                part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                for part in getattr(rdata, "strings", [str(rdata)])
            ).strip('" ')
            if joined:
                txt_values.append(joined)
    except Exception:
        try:
            proc = subprocess.run(
                ["dig", "+short", "TXT", record_fqdn],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            for line in (proc.stdout or "").splitlines():
                cleaned = line.strip().strip('"').strip()
                if cleaned:
                    txt_values.append(cleaned)
        except Exception:
            return False

    return any(
        hmac.compare_digest(hash_owner_key(val), expected_token_hash)
        for val in txt_values
    )