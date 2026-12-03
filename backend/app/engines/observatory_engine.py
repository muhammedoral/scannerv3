import ipaddress
import json
import socket
from typing import cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.engines.base import EngineFinding, EngineResult, EngineStatus
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

OBSERVATORY_API_URL = "https://observatory-api.mdn.mozilla.net/api/v2/scan"
OBSERVATORY_REQUEST_TIMEOUT_SECONDS = 30
OBSERVATORY_MAX_RESPONSE_BYTES = 1_000_000


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="observatory",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"failed_header_checks": "unknown"},
    )


def _skipped(message: str, **summary: object) -> EngineResult:
    return EngineResult(
        tool_name="observatory",
        status="completed",
        raw_summary={"message": message, "skipped": True, **summary},
        severity_hints={"failed_header_checks": "unknown"},
    )


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> None:
        return None


def _is_public_fqdn(hostname: str, port: int) -> bool:
    if "." not in hostname or hostname.endswith(".localhost"):
        return False
    try:
        ipaddress.ip_address(hostname)
        return False
    except ValueError:
        pass

    try:
        address_info = socket.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
        addresses = {
            ipaddress.ip_address(record[4][0])
            for record in address_info
        }
    except (OSError, ValueError):
        return False
    return bool(addresses) and all(address.is_global for address in addresses)


def _request_observatory(hostname: str) -> dict[str, object]:
    url = f"{OBSERVATORY_API_URL}?{urlencode({'host': hostname})}"
    request = Request(
        url,
        data=b"",
        headers={"Accept": "application/json"},
        method="POST",
    )
    opener = build_opener(_NoRedirectHandler())
    with opener.open(request, timeout=OBSERVATORY_REQUEST_TIMEOUT_SECONDS) as response:
        body = response.read(OBSERVATORY_MAX_RESPONSE_BYTES + 1)
    if len(body) > OBSERVATORY_MAX_RESPONSE_BYTES:
        raise ValueError("Mozilla Observatory yanıtı boyut sınırını aştı.")
    report: object = json.loads(body)
    if not isinstance(report, dict):
        raise ValueError("Mozilla Observatory beklenmeyen JSON biçimi döndürdü.")
    return cast(dict[str, object], report)


def run_observatory_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    target = urlsplit(canonical_target)
    hostname = target.hostname
    port = target.port or (443 if target.scheme.lower() == "https" else 80)
    if hostname is None:
        return _failure("failed", "Hedef geçerli bir alan adı içermiyor.")
    if not _is_public_fqdn(hostname, port):
        return _skipped(
            "Mozilla Observatory yalnızca genel internetten erişilebilen alan adlarında çalışır.",
            target=canonical_target,
            tls_score=None,
        )

    try:
        report = _request_observatory(hostname)
    except HTTPError as exc:
        return _failure(
            "failed",
            f"Mozilla Observatory HTTP {exc.code} hatası döndürdü.",
            target=canonical_target,
        )
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return _failure(
            "failed",
            f"Mozilla Observatory isteği başarısız: {str(exc)[:300]}",
            target=canonical_target,
        )

    if report.get("error"):
        error = report.get("error")
        message = report.get("message")
        return _failure(
            "failed",
            "Mozilla Observatory hedefi tarayamadı.",
            error=str(error)[:200],
            detail=str(message)[:300] if message else None,
        )

    score = report.get("score")
    tests_failed = report.get("tests_failed")
    tests_passed = report.get("tests_passed")
    tests_quantity = report.get("tests_quantity")
    grade = report.get("grade")
    if (
        not isinstance(score, int)
        or isinstance(score, bool)
        or not isinstance(tests_failed, int)
        or isinstance(tests_failed, bool)
        or not isinstance(tests_passed, int)
        or isinstance(tests_passed, bool)
        or not isinstance(tests_quantity, int)
        or isinstance(tests_quantity, bool)
    ):
        return _failure("failed", "Mozilla Observatory yanıtında özet puan alanları eksik.")

    grade_value = grade[:20] if isinstance(grade, str) else None
    findings: list[EngineFinding] = []
    if tests_failed > 0:
        findings.append(
            EngineFinding(
                finding_id="observatory-failed-header-checks",
                title="Mozilla Observatory başarısız güvenlik başlığı kontrolleri tespit etti",
                severity="unknown",
                description=(
                    f"Mozilla Observatory {tests_quantity} kontrolden {tests_failed} tanesinin "
                    f"başarısız olduğunu bildirdi (Not: {grade_value or 'Bilinmiyor'}, Puan: {score})."
                ),
                url=canonical_target,
                evidence={
                    "tests_failed": tests_failed,
                    "tests_passed": tests_passed,
                    "tests_quantity": tests_quantity,
                    "grade": grade_value,
                    "score": score,
                },
            )
        )

    return EngineResult(
        tool_name="observatory",
        status="completed",
        findings=findings,
        raw_summary={
            "message": (
                f"Mozilla Observatory notu: {grade_value or 'bilinmiyor'}, puanı: {score}."
            ),
            "target": canonical_target,
            "grade": grade_value,
            "score": score,
            "tests_failed": tests_failed,
            "tests_passed": tests_passed,
            "tests_quantity": tests_quantity,
            "tls_score": None,
        },
        severity_hints={"failed_header_checks": "unknown"},
    )