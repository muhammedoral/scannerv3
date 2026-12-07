import ipaddress
import json
import re
import socket
from http.client import HTTPMessage
from typing import IO, cast
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.engines.base import EngineFinding, EngineResult, EngineStatus
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

SHODAN_API_BASE_URL = "https://internetdb.shodan.io"
SHODAN_REQUEST_TIMEOUT_SECONDS = 20
SHODAN_MAX_RESPONSE_BYTES = 1_000_000
SHODAN_MAX_FINDINGS = 500

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="shodan",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"open_port": "info", "cve": "unknown"},
    )


def _skipped(message: str, **summary: object) -> EngineResult:
    return EngineResult(
        tool_name="shodan",
        status="completed",
        raw_summary={"message": message, "skipped": True, **summary},
        severity_hints={"open_port": "info", "cve": "unknown"},
    )


class _SameHostRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> Request | None:
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != "internetdb.shodan.io":
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _request_internetdb(
    ip_address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> dict[str, object]:
    url = f"{SHODAN_API_BASE_URL}/{quote(ip_address.compressed, safe='')}"
    request = Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "BERSEZ-Security-Scanner/1.0",
        },
    )
    opener = build_opener(_SameHostRedirectHandler())
    with opener.open(request, timeout=SHODAN_REQUEST_TIMEOUT_SECONDS) as response:
        body = response.read(SHODAN_MAX_RESPONSE_BYTES + 1)
    if len(body) > SHODAN_MAX_RESPONSE_BYTES:
        raise ValueError("Shodan InternetDB yanıtı boyut sınırını aştı.")
    report: object = json.loads(body)
    if not isinstance(report, dict):
        raise ValueError("Shodan InternetDB beklenmeyen JSON biçimi döndürdü.")
    return cast(dict[str, object], report)


def _resolve_target_ip(
    hostname: str, port: int
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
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
    if not addresses:
        raise OSError("Hedef alan adı bir IP adresine çözümlenemedi.")
    for addr in addresses:
        if isinstance(addr, ipaddress.IPv4Address) and addr.is_global:
            return addr
    for addr in addresses:
        if addr.is_global:
            return addr
    return addresses[0]


def run_shodan_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    target = urlsplit(canonical_target)
    hostname = target.hostname
    port = target.port or (443 if target.scheme.lower() == "https" else 80)
    if hostname is None:
        return _failure("failed", "Hedef geçerli bir alan adı içermiyor.")

    try:
        ip_address = _resolve_target_ip(hostname, port)
    except (OSError, ValueError) as exc:
        return _failure("failed", f"Hedef IP adresi çözümlenemedi: {str(exc)[:300]}")

    if ip_address is None or not ip_address.is_global:
        return _skipped(
            "Shodan InternetDB yalnızca genel internet IP adresleri için sorgulanır.",
            ip=ip_address.compressed if ip_address else None,
        )

    try:
        report = _request_internetdb(ip_address)
    except HTTPError as exc:
        if exc.code == 404:
            return _skipped(
                "Shodan InternetDB veritabanında bu IP için kayıt bulunamadı.",
                ip=ip_address.compressed,
            )
        return _failure(
            "failed",
            f"Shodan InternetDB HTTP {exc.code} hatası döndürdü.",
            ip=ip_address.compressed,
            http_status=exc.code,
        )
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return _failure(
            "failed",
            f"Shodan InternetDB isteği başarısız: {str(exc)[:300]}",
            ip=ip_address.compressed,
        )

    if report.get("ip") != ip_address.compressed:
        return _failure(
            "failed",
            "Shodan InternetDB beklenmeyen bir IP yanıtı döndürdü.",
            ip=ip_address.compressed,
        )

    ports = report.get("ports")
    vulnerabilities = report.get("vulns")
    cpes = report.get("cpes")
    if not isinstance(ports, list) or not isinstance(vulnerabilities, list):
        return _failure(
            "failed",
            "Shodan InternetDB yanıtında port veya zafiyet listesi eksik.",
            ip=ip_address.compressed,
        )
    ports = cast(list[object], ports)
    vulnerabilities = cast(list[object], vulnerabilities)
    cpes = cast(list[object], cpes) if isinstance(cpes, list) else []

    findings: list[EngineFinding] = []
    seen_ports: set[int] = set()
    seen_cves: set[str] = set()
    invalid_entries = 0
    for port_value in ports[:SHODAN_MAX_FINDINGS]:
        if (
            not isinstance(port_value, int)
            or isinstance(port_value, bool)
            or not 1 <= port_value <= 65535
        ):
            invalid_entries += 1
            continue
        if port_value in seen_ports:
            continue
        seen_ports.add(port_value)
        findings.append(
            EngineFinding(
                finding_id=f"shodan-port-{port_value}",
                title=f"Shodan açık port kaydı: {port_value}",
                severity="info",
                description="Shodan InternetDB bu IP adresi için pasif açık port gözlemi bildirdi.",
                url=canonical_target,
                evidence={"port": port_value, "ip": ip_address.compressed},
            )
        )
        if len(findings) >= SHODAN_MAX_FINDINGS:
            break

    for vulnerability in vulnerabilities[:SHODAN_MAX_FINDINGS]:
        if not isinstance(vulnerability, str) or not _CVE_PATTERN.fullmatch(vulnerability):
            invalid_entries += 1
            continue
        cve = vulnerability.upper()
        if cve in seen_cves or len(findings) >= SHODAN_MAX_FINDINGS:
            continue
        seen_cves.add(cve)
        findings.append(
            EngineFinding(
                finding_id=f"shodan-{cve.lower()}",
                title=f"Shodan CVE kaydı: {cve}",
                severity="unknown",
                description="Shodan InternetDB bu IP adresiyle ilişkili bir CVE kaydı bildirdi.",
                url=canonical_target,
                evidence={"cve": cve, "ip": ip_address.compressed},
            )
        )

    cpe_values = [
        value[:250]
        for value in cpes[:50]
        if isinstance(value, str) and value
    ]
    truncated = len(ports) + len(vulnerabilities) > SHODAN_MAX_FINDINGS
    return EngineResult(
        tool_name="shodan",
        status="partial" if truncated else "completed",
        findings=findings,
        raw_summary={
            "message": (
                f"Shodan InternetDB {len(seen_ports)} açık port ve {len(seen_cves)} CVE kaydı döndürdü."
            ),
            "ip": ip_address.compressed,
            "ports": sorted(seen_ports),
            "cves": sorted(seen_cves),
            "cpes": cpe_values,
            "invalid_entries": invalid_entries,
            "truncated": truncated,
        },
        severity_hints={"open_port": "info", "cve": "unknown"},
    )