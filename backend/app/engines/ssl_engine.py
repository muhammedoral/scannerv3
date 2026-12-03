import ipaddress
import socket
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from app.engines.base import EngineFinding, EngineResult, EngineStatus, Severity
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

SSLYZE_NETWORK_TIMEOUT_SECONDS = 10
SSLYZE_MAX_RETRIES = 1
SSLYZE_MAX_FINDINGS = 500

_PROTOCOLS: tuple[tuple[str, str, Severity], ...] = (
    ("ssl_2_0_cipher_suites", "SSL 2.0", "critical"),
    ("ssl_3_0_cipher_suites", "SSL 3.0", "high"),
    ("tls_1_0_cipher_suites", "TLS 1.0", "medium"),
    ("tls_1_1_cipher_suites", "TLS 1.1", "medium"),
    ("tls_1_2_cipher_suites", "TLS 1.2", "info"),
    ("tls_1_3_cipher_suites", "TLS 1.3", "info"),
)
_WEAK_CIPHER_MARKERS = ("NULL", "EXPORT", "RC4", "3DES", "DES-CBC", "MD5", "ANON")


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="sslyze",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={
            "weak_protocol": "high",
            "weak_cipher": "medium",
            "certificate_validation": "high",
        },
    )


def _skipped(message: str, **summary: object) -> EngineResult:
    return EngineResult(
        tool_name="sslyze",
        status="completed",
        raw_summary={"message": message, "skipped": True, **summary},
        severity_hints={
            "weak_protocol": "high",
            "weak_cipher": "medium",
            "certificate_validation": "high",
        },
    )


def _status_name(value: object) -> str:
    status = getattr(value, "value", value)
    return status.upper() if isinstance(status, str) else ""


def _scan_server(
    hostname: str,
    port: int,
    ip_address: str,
) -> object | None:
    from sslyze import (
        ScanCommand,
        Scanner,
        ServerNetworkConfiguration,
        ServerNetworkLocation,
        ServerScanRequest,
    )

    server_location = ServerNetworkLocation(
        hostname=hostname,
        port=port,
        ip_address=ip_address,
    )
    network_configuration = ServerNetworkConfiguration(
        tls_server_name_indication=hostname,
        network_timeout=SSLYZE_NETWORK_TIMEOUT_SECONDS,
        network_max_retries=SSLYZE_MAX_RETRIES,
    )
    scan_commands = {
        ScanCommand.SSL_2_0_CIPHER_SUITES,
        ScanCommand.SSL_3_0_CIPHER_SUITES,
        ScanCommand.TLS_1_0_CIPHER_SUITES,
        ScanCommand.TLS_1_1_CIPHER_SUITES,
        ScanCommand.TLS_1_2_CIPHER_SUITES,
        ScanCommand.TLS_1_3_CIPHER_SUITES,
        ScanCommand.CERTIFICATE_INFO,
    }
    request = ServerScanRequest(
        server_location=server_location,
        network_configuration=network_configuration,
        scan_commands=scan_commands,
    )
    scanner = Scanner(
        per_server_concurrent_connections_limit=5,
        concurrent_server_scans_limit=1,
    )
    scanner.queue_scans([request])
    return next(scanner.get_results(), None)


def _add_finding(
    findings: list[EngineFinding],
    *,
    finding_id: str,
    title: str,
    severity: Severity,
    description: str,
    target_url: str,
    evidence: dict[str, str | int | float | bool | None],
) -> None:
    if len(findings) < SSLYZE_MAX_FINDINGS:
        findings.append(
            EngineFinding(
                finding_id=finding_id,
                title=title,
                severity=severity,
                description=description,
                url=target_url,
                evidence=evidence,
            )
        )


def _parse_scan_result(scan: object, target_url: str) -> EngineResult:
    if _status_name(getattr(scan, "scan_status", None)) != "COMPLETED":
        return _failure(
            "failed",
            "SSLyze hedef sunucuyla TLS bağlantısı kuramadı.",
        )

    scan_result = getattr(scan, "scan_result", None)
    if scan_result is None:
        return _failure("failed", "SSLyze tarama sonucu döndürmedi.")

    findings: list[EngineFinding] = []
    supported_protocols: list[str] = []
    attempt_errors: list[str] = []
    completed_attempts = 0
    weak_cipher_count = 0
    certificate_summary: dict[str, str | int | bool | None] | None = None

    for field_name, protocol_name, severity in _PROTOCOLS:
        attempt = getattr(scan_result, field_name)
        if _status_name(getattr(attempt, "status", None)) != "COMPLETED":
            attempt_errors.append(protocol_name)
            continue

        protocol_result = getattr(attempt, "result", None)
        if protocol_result is None:
            attempt_errors.append(protocol_name)
            continue
        completed_attempts += 1
        if not bool(getattr(protocol_result, "is_tls_version_supported", False)):
            continue

        supported_protocols.append(protocol_name)
        if severity != "info":
            _add_finding(
                findings,
                finding_id=f"sslyze-protocol-{protocol_name.lower().replace(' ', '-')}",
                title=f"Eski protokol destekleniyor: {protocol_name}",
                severity=severity,
                description=f"Hedef TLS servisi {protocol_name} bağlantısını kabul ediyor.",
                target_url=target_url,
                evidence={"protocol": protocol_name},
            )

        for accepted in getattr(protocol_result, "accepted_cipher_suites", []):
            cipher_suite = getattr(accepted, "cipher_suite", None)
            cipher_name = getattr(cipher_suite, "name", None)
            if not isinstance(cipher_name, str):
                continue
            normalized_name = cipher_name.upper()
            if not any(marker in normalized_name for marker in _WEAK_CIPHER_MARKERS):
                continue
            weak_cipher_count += 1
            _add_finding(
                findings,
                finding_id=f"sslyze-weak-cipher-{protocol_name.lower().replace(' ', '-')}-{cipher_name[:80]}",
                title=f"Zayıf şifreleme paketi kabul ediliyor: {cipher_name[:120]}",
                severity="high" if protocol_name in {"SSL 2.0", "SSL 3.0"} else "medium",
                description=f"Hedef TLS servisi {protocol_name} altında zayıf bir şifreleme paketi kabul ediyor.",
                target_url=target_url,
                evidence={"protocol": protocol_name, "cipher_suite": cipher_name[:200]},
            )

    certificate_attempt = getattr(scan_result, "certificate_info")
    certificate_result = getattr(certificate_attempt, "result", None)
    if _status_name(getattr(certificate_attempt, "status", None)) == "COMPLETED" and certificate_result:
        completed_attempts += 1
        deployments = getattr(certificate_result, "certificate_deployments", [])
        if deployments:
            deployment = deployments[0]
            chain = getattr(deployment, "received_certificate_chain", [])
            if chain:
                leaf_certificate = chain[0]
                subject = leaf_certificate.subject.rfc4514_string()[:500]
                issuer = leaf_certificate.issuer.rfc4514_string()[:500]
                expires_at = getattr(leaf_certificate, "not_valid_after_utc", None)
                if expires_at is None:
                    expires_at = leaf_certificate.not_valid_after.replace(tzinfo=timezone.utc)
                elif expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                not_before = getattr(leaf_certificate, "not_valid_before_utc", None)
                if not_before is None:
                    not_before = leaf_certificate.not_valid_before.replace(tzinfo=timezone.utc)
                elif not_before.tzinfo is None:
                    not_before = not_before.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                certificate_evidence: dict[str, str | int | float | bool | None] = {
                    "subject": subject,
                    "issuer": issuer,
                    "expires_at": expires_at.isoformat(),
                    "not_valid_before": not_before.isoformat(),
                }
                certificate_summary = {
                    "subject": subject,
                    "issuer": issuer,
                    "expires_at": expires_at.isoformat(),
                    "not_valid_before": not_before.isoformat(),
                }
                if expires_at <= now:
                    _add_finding(
                        findings,
                        finding_id="sslyze-certificate-expired",
                        title="TLS sertifikasının süresi dolmuş",
                        severity="high",
                        description="Sunucu sertifikasının geçerlilik süresi sona ermiş.",
                        target_url=target_url,
                        evidence=certificate_evidence,
                    )
                elif not_before > now:
                    _add_finding(
                        findings,
                        finding_id="sslyze-certificate-not-yet-valid",
                        title="TLS sertifikası henüz geçerli değil",
                        severity="high",
                        description="Sunucu sertifikasının geçerlilik başlangıç tarihi henüz gelmemiş.",
                        target_url=target_url,
                        evidence=certificate_evidence,
                    )
                elif expires_at <= now + timedelta(days=30):
                    _add_finding(
                        findings,
                        finding_id="sslyze-certificate-expiring-soon",
                        title="TLS sertifikasının süresi 30 gün içinde doluyor",
                        severity="medium",
                        description="Sunucu sertifikasının yenilenmesi gerekiyor.",
                        target_url=target_url,
                        evidence=certificate_evidence,
                    )

            path_results = getattr(deployment, "path_validation_results", [])
            if certificate_summary is not None:
                certificate_summary["chain_trusted"] = (
                    any(
                        getattr(path_result, "was_validation_successful", False)
                        for path_result in path_results
                    )
                    if path_results
                    else None
                )
                chain_order_valid = getattr(deployment, "received_chain_has_valid_order", None)
                certificate_summary["chain_order_valid"] = (
                    chain_order_valid if isinstance(chain_order_valid, bool) else None
                )
            if path_results and not any(
                getattr(path_result, "was_validation_successful", False)
                for path_result in path_results
            ):
                _add_finding(
                    findings,
                    finding_id="sslyze-certificate-untrusted",
                    title="TLS sertifika zinciri güven doğrulamasından geçemedi",
                    severity="high",
                    description="SSLyze sertifika zincirini güvenilir kök sertifikalarla doğrulayamadı.",
                    target_url=target_url,
                    evidence={"trust_store_results": len(path_results)},
                )
            if getattr(deployment, "received_chain_has_valid_order", None) is False:
                _add_finding(
                    findings,
                    finding_id="sslyze-certificate-chain-order",
                    title="TLS sertifika zinciri sırası hatalı",
                    severity="medium",
                    description="Sunucu sertifika zincirini beklenmeyen bir sırada döndürdü.",
                    target_url=target_url,
                    evidence={"chain_length": len(getattr(deployment, "received_certificate_chain", []))},
                )
    else:
        attempt_errors.append("certificate_info")

    if completed_attempts == 0:
        return _failure(
            "failed",
            "SSLyze hiçbir TLS veya sertifika kontrolünü tamamlayamadı.",
            failed_checks=attempt_errors,
        )

    truncated = len(findings) >= SSLYZE_MAX_FINDINGS
    status: EngineStatus = "partial" if attempt_errors or truncated else "completed"
    return EngineResult(
        tool_name="sslyze",
        status=status,
        findings=findings,
        raw_summary={
            "message": (
                f"SSLyze {len(supported_protocols)} desteklenen protokol ve "
                f"{weak_cipher_count} zayıf şifreleme paketi tespit etti."
            ),
            "target": target_url,
            "supported_protocols": supported_protocols,
            "weak_cipher_count": weak_cipher_count,
            "completed_checks": completed_attempts,
            "failed_checks": attempt_errors,
            "certificate": certificate_summary,
            "truncated": truncated,
        },
        severity_hints={
            "weak_protocol": "high",
            "weak_cipher": "medium",
            "certificate_validation": "high",
        },
    )


def run_ssl_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    target = urlsplit(canonical_target)
    if target.scheme.lower() != "https":
        return _skipped(
            "Hedef HTTPS kullanmadığı için SSLyze taraması atlandı.",
            target=canonical_target,
        )

    hostname = target.hostname
    port = target.port or 443
    if hostname is None:
        return _failure("failed", "Hedef geçerli bir alan adı içermiyor.")

    try:
        address_info = socket.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
        addresses = [
            ipaddress.ip_address(record[4][0])
            for record in address_info
        ]
    except (OSError, ValueError) as exc:
        return _failure("failed", f"Hedef TLS adresi çözümlenemedi: {str(exc)[:300]}")

    if not addresses:
        return _failure("failed", "Hedef için geçerli bir IP adresi bulunamadı.")

    ip_address = next(
        (addr for addr in addresses if isinstance(addr, ipaddress.IPv4Address)),
        addresses[0],
    )
    try:
        scan = _scan_server(hostname, port, ip_address.compressed)
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        return _failure("failed", f"SSLyze çalıştırılamadı: {str(exc)[:300]}")
    if scan is None:
        return _failure("failed", "SSLyze tarama sonucu döndürmedi.")
    return _parse_scan_result(scan, canonical_target)