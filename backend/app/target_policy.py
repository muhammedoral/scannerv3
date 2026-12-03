import ipaddress
import re
import socket
from urllib.parse import urlsplit

from app.config import settings


class TargetPolicyError(ValueError):
    pass


LAB_TARGET_HOSTNAME = "juice-shop"
LAB_TARGET_URL = "http://juice-shop:3000"
VULN_LAB_HOSTNAME = "vuln-lab"
VULN_LAB_URL = "http://vuln-lab:8081"
LAB_TARGET_HOSTNAMES = frozenset({LAB_TARGET_HOSTNAME, VULN_LAB_HOSTNAME})
LAB_TARGET_URLS = frozenset({LAB_TARGET_URL, VULN_LAB_URL})

_SERVICE_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_DOMAIN_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

BLOCKED_TLDS: tuple[str, ...] = (
    ".gov",
    ".gov.tr",
    ".mil",
    ".mil.tr",
    ".pol.tr",
    ".tsk.tr",
    ".bel.tr",
    ".gov.uk",
    ".gov.us",
    ".local",
    ".internal",
)

BLOCKED_DOMAINS: frozenset[str] = frozenset(
    {
        "turkiye.gov.tr",
        "tcmb.gov.tr",
        "bddk.org.tr",
        "ziraatbank.com.tr",
        "isbank.com.tr",
        "garantibbva.com.tr",
        "akbank.com",
        "vakifbank.com.tr",
        "halkbank.com.tr",
        "yapikredi.com.tr",
        "qnb.com.tr",
        "qnbfinansbank.com",
        "denizbank.com",
        "teb.com.tr",
        "ing.com.tr",
        "hsbc.com.tr",
        "kuveytturk.com.tr",
        "albaraka.com.tr",
        "turkiyefinans.com.tr",
        "enpara.com",
        "odeabank.com.tr",
        "fibabanka.com.tr",
        "sekerbank.com.tr",
        "anadolubank.com.tr",
        "aktifbank.com.tr",
        "paypal.com",
        "stripe.com",
    }
)


def is_blacklisted_hostname(hostname: str) -> bool:
    normalized = hostname.strip().lower().rstrip(".")
    if any(normalized.endswith(suffix) for suffix in BLOCKED_TLDS):
        return True
    return any(
        normalized == domain or normalized.endswith(f".{domain}")
        for domain in BLOCKED_DOMAINS
    )


def _reject_private_dns_resolution(hostname: str) -> None:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return

    for info in infos:
        raw_ip = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise TargetPolicyError(
                "Hedef alan adı özel veya yerel bir IP adresine çözümlendiği için engellendi."
            )


def _canonicalize_target(target_url: str, *, allow_external: bool = True) -> str:
    raw = target_url.strip()
    if not raw:
        raise TargetPolicyError("Hedef adresi boş olamaz.")

    if "://" not in raw:
        scheme_prefix = settings.default_target_scheme.strip().lower()
        if scheme_prefix not in {"http", "https"}:
            scheme_prefix = "https"
        raw = f"{scheme_prefix}://{raw}"

    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise TargetPolicyError("Hedef adresi geçersiz.") from exc

    scheme = parsed.scheme.lower()
    if (
        scheme not in {"http", "https"}
        or not parsed.netloc
        or hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise TargetPolicyError(
            "Yalnızca geçerli HTTP(S) alan adı adreslerine izin verilir (yol, sorgu veya kimlik bilgisi olmadan)."
        )

    hostname = hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise TargetPolicyError("Doğrudan IP adresleri güvenlik politikası gereği taranamaz.")

    if hostname == "localhost":
        raise TargetPolicyError("localhost güvenlik politikası gereği taranamaz.")

    is_local_service = "." not in hostname and bool(_SERVICE_NAME.fullmatch(hostname))
    is_external_domain = (
        allow_external and "." in hostname and bool(_DOMAIN_NAME.fullmatch(hostname))
    )

    if is_local_service:
        if not settings.lab_mode_enabled:
            raise TargetPolicyError("Yerel laboratuvar modu etkin değil.")
        if port is None or not 1 <= port <= 65535:
            raise TargetPolicyError("Yerel servis adresleri geçerli bir port içermelidir.")
        return f"{scheme}://{hostname}:{port}"

    if not is_external_domain:
        raise TargetPolicyError("Geçerli bir alan adı girin (ör. ornek-siteniz.com).")

    if is_blacklisted_hostname(hostname):
        raise TargetPolicyError(
            "Devlet kurumları, askeri alan adları ve bankalar kara liste gereği taranamaz."
        )

    _reject_private_dns_resolution(hostname)

    if port is not None:
        if not 1 <= port <= 65535:
            raise TargetPolicyError("Geçersiz port numarası.")
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            return f"{scheme}://{hostname}"
        return f"{scheme}://{hostname}:{port}"

    return f"{scheme}://{hostname}"


def is_lab_target_url(target_url: str) -> bool:
    parsed = urlsplit(target_url)
    hostname = (parsed.hostname or "").lower()
    return hostname in LAB_TARGET_HOSTNAMES


def allowed_target_urls() -> frozenset[str]:
    configured_targets = [
        item.strip()
        for item in settings.allowed_targets.split(",")
        if item.strip()
    ]
    if not configured_targets:
        return frozenset()
    return frozenset(
        _canonicalize_target(item, allow_external=True) for item in configured_targets
    )


def validate_local_service_url(service_url: str) -> str:
    return _canonicalize_target(service_url, allow_external=False)


def validate_allowed_target_url(target_url: str) -> str:
    return _canonicalize_target(target_url, allow_external=True)


def resolve_scan_target(hostname: str, *, lab_mode_enabled: bool) -> tuple[str, list[str]]:
    raw = hostname.strip()
    if not raw:
        raise TargetPolicyError("Hedef alan adı boş olamaz.")

    configured_matches = [
        target_url
        for target_url in allowed_target_urls()
        if urlsplit(target_url).hostname == raw.lower().rstrip(".")
    ]
    if len(configured_matches) == 1:
        matched_url = configured_matches[0]
        if is_lab_target_url(matched_url) and not lab_mode_enabled:
            raise TargetPolicyError("Yerel laboratuvar modu etkin değil.")
        return matched_url, []

    canonical_url = _canonicalize_target(raw, allow_external=True)
    if is_lab_target_url(canonical_url) and not lab_mode_enabled:
        raise TargetPolicyError("Yerel laboratuvar modu etkin değil.")
    return canonical_url, []